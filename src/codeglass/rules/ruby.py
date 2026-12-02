"""Ruby rule pack: the sinks behind the common Ruby/Rails/Sinatra CTF bugs
(command injection, ERB SSTI, Marshal/YAML deserialization, send/eval,
file reads, SQL)."""

from __future__ import annotations

from typing import Optional

from .base import ApiRule, CallView, ImportHint, LanguageRules, MemberRule
from .common import COMMON_KV

R = ApiRule
M = MemberRule


def _send(cv: CallView) -> Optional[dict]:
    if cv.arg(0) is not None:
        return {"skip": True}
    return None


def _yaml(cv: CallView) -> Optional[dict]:
    txt = " ".join(cv.arg_texts[1:])
    if "safe_load" in cv.name or "permitted_classes" in txt:
        return {"skip": True}
    return {"flag": "high", "flag_title": "Unsafe YAML load (arbitrary object construction)",
            "note": "YAML.load / Psych.load build arbitrary Ruby objects from the document, so any untrusted or "
                    "attacker-writable YAML is a deserialization RCE vector; use YAML.safe_load"}


API = [
    # command execution
    R("rb.system", ("system", "exec", "spawn", "Kernel.system", "Kernel.exec", "Kernel.spawn",
                    "Open3.capture2", "Open3.capture3", "Open3.popen3", "Open3.popen2", "IO.popen", "Process.spawn",
                    "PTY.spawn"),
      "exec", "runs an OS command through the shell", sink="command", sink_args=(0,), severity="critical",
      note="interpolating request data into the command string is command injection; use the array form (system('cmd', arg))"),
    # A `backtick` subshell: the grammar splits the command into several pieces,
    # so every arg is part of the command line (sink_args=None = all args).
    R("rb.backtick", ("`backtick`",), "exec", "runs an OS command through the shell", sink="command",
      severity="critical",
      note="interpolating request data into the command string is command injection; use the array form (system('cmd', arg))"),
    R("rb.open", ("open", "Kernel.open", "URI.open"), "exec",
      "Kernel#open runs a command when the argument starts with '|'", sink="command", sink_args=(0,), severity="high",
      confidence=0.6, note="open('|cmd') executes cmd; use File.open for files"),
    # dynamic code
    R("rb.eval", ("eval", "Kernel.eval", "instance_eval", "class_eval", "module_eval", "binding.eval"), "code-eval",
      "evaluates a string as Ruby code", sink="code", sink_args=(0,), severity="critical"),
    R("rb.send", ("send", "__send__", "public_send", "*.send", "*.__send__", "*.public_send"), "reflection",
      "calls a method chosen by name at runtime", sink="reflection", sink_args=(0,), severity="high", check=_send,
      note="a user-controlled method name can reach dangerous methods (send(:system, ...))"),
    # templates / SSTI
    R("rb.erb", ("ERB.new", "Erubi.new", "Erubis.new", "Erubis.Eruby.new", "Tilt.new"), "template",
      "compiles an ERB/Erubi template", sink="template", sink_args=(0,), severity="critical",
      note="if request data becomes part of the template source this is SSTI (<%= %> runs Ruby); also watch result(binding)"),
    R("rb.render-inline", ("*.render", "render", "slim.render", "haml.render"), "template", "renders a template",
      sink="template", severity="high", confidence=0.5,
      note="render inline:/with a dynamic template string evaluates embedded Ruby"),
    # deserialization
    R("rb.marshal", ("Marshal.load", "Marshal.restore"), "deserialize", "deserializes a Marshal blob", sink="deserialize",
      sink_args=(0,), severity="critical", note="Marshal.load on untrusted bytes instantiates objects and runs gadget code"),
    R("rb.yaml", ("YAML.load", "Psych.load", "YAML.unsafe_load", "Psych.unsafe_load", "YAML.load_file", "Psych.load_stream"),
      "deserialize", "parses YAML (the unsafe loaders build arbitrary objects)", sink="deserialize", sink_args=(0,),
      severity="high", check=_yaml),
    R("rb.oj", ("Oj.load", "Oj.object_load"), "deserialize", "deserializes JSON into objects (Oj object mode)",
      sink="deserialize", sink_args=(0,), severity="high"),
    # SQL
    R("rb.sql", ("*.execute", "*.exec", "*.exec_query", "*.exec_params", "*.query", "*.select_all", "*.find_by_sql",
                 "*.where", "*.order", "*.group", "*.having", "*.pluck", "*.count_by_sql", "ActiveRecord.Base.connection",
                 "*.from", "*.joins", "*.sanitize_sql", "*.update_all", "*.delete_all"),
      "sql", "runs a SQL query", sink="sql", sink_args=(0,), severity="high", confidence=0.55,
      note="string interpolation into where/order/find_by_sql is SQL injection; use parameter placeholders (where('a = ?', x))"),
    # filesystem
    R("rb.file-read", ("File.read", "File.open", "File.readlines", "File.foreach", "IO.read", "IO.readlines", "File.new",
                       "Dir.glob", "Dir.entries", "File.binread", "Pathname.new", "FileUtils.cp", "send_file", "*.send_file"),
      "fs-read", "reads a file", sink="path", sink_args=(0,), severity="high", confidence=0.7,
      note="interpolating request data into the path is path traversal (../../etc/passwd)"),
    R("rb.file-write", ("File.write", "File.binwrite", "IO.write", "FileUtils.mv", "FileUtils.rm", "FileUtils.rm_rf",
                        "File.delete", "File.unlink"),
      "fs-write", "writes, moves or deletes files", sink="path", sink_args=(0,), severity="high", confidence=0.7),
    # http client / ssrf
    R("rb.http", ("Net.HTTP.get", "Net.HTTP.post", "Net.HTTP.start", "HTTParty.get", "HTTParty.post", "RestClient.get",
                  "RestClient.post", "Faraday.get", "open-uri.open"),
      "http-client", "makes an outbound HTTP request", sink="ssrf", sink_args=(0,), severity="medium", confidence=0.6),
    # encoding (pass-through)
    R("rb.encoding", ("Base64.decode64", "Base64.encode64", "Base64.strict_decode64", "Base64.urlsafe_decode64",
                      "URI.decode_www_form", "CGI.unescape", "Zlib.inflate", "unpack", "unpack1", "pack", "hex"),
      "encoding", "encodes/decodes data"),
    # route registration (Sinatra / Rails)
    R("rb.route", ("get", "post", "put", "delete", "patch", "options"), "http-server",
      "registers a route handler", confidence=0.5),
]

MEMBERS = [
    M("rb.params", ("params", "cookies", "session", "request.params", "request.body", "request.env", "request.GET",
                    "request.POST", "request.parameters", "request.query_string", "request.path", "env.rack.input"),
      "http-server", "HTTP request data", source="http"),
    M("rb.argv", ("ARGV",), "input", "command-line arguments", source="argv"),
    M("rb.env", ("ENV",), "env", "environment variables", source="env"),
]

IMPORTS = [
    ImportHint("sinatra", "http-server", "Sinatra web framework"),
    ImportHint("rails", "http-server", "Rails web framework"),
    ImportHint("erb", "template", "ERB templates"),
    ImportHint("yaml", "deserialize", "YAML parsing"),
    ImportHint("open3", "exec", "subprocess with pipes"),
    ImportHint("net/http", "http-client", "HTTP client"),
    ImportHint("pdfkit", "exec", "PDFKit (wkhtmltopdf wrapper; option-injection history)"),
]

RULES = LanguageRules(
    language="ruby",
    api=API,
    members=MEMBERS,
    imports=IMPORTS,
    receiver_propagators=("push", "<<", "concat", "append", "unshift", "insert"),
    comparators=("==", "eql?", "equal?", "secure_compare", "*.secure_compare"),
    route_methods=("get", "post", "put", "delete", "patch", "options", "namespace", "resources"),
)
