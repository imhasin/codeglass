require 'sinatra'
require 'yaml'
require 'erb'

# A deliberately vulnerable Sinatra app — the kind of Ruby web code that
# shows up in CTF / OSCP-style boxes. Every handler takes request data and
# reaches a dangerous sink.

get '/ping' do
  host = params[:host]
  # command injection: request data interpolated into the shell command
  system("ping -c 1 #{host}")
end

get '/trace' do
  # backtick subshell is also a command sink
  `traceroute #{params[:host]}`
end

post '/restore' do
  blob = Base64.decode64(params[:state])
  # unsafe deserialization: Marshal.load runs gadget code on untrusted bytes
  Marshal.load(blob)
end

post '/config' do
  # unsafe YAML load builds arbitrary Ruby objects
  YAML.load(params[:yaml])
end

get '/greet' do
  name = params[:name]
  # SSTI: request data becomes part of the template source
  ERB.new("<h1>Hello #{name}</h1>").result(binding)
end

get '/invoke' do
  # reflection: a user-chosen method name can reach dangerous methods
  Widget.new.send(params[:action])
end

get '/file' do
  # path traversal: request data interpolated into a file path
  File.read("/var/data/#{params[:doc]}")
end

get '/user' do
  # SQL injection: string interpolation into a query
  DB.execute("SELECT * FROM users WHERE name = '#{params[:name]}'")
end

# A safe handler for contrast: the array form of system is not injectable.
get '/safe' do
  system("ping", "-c", "1", params[:host])
end
