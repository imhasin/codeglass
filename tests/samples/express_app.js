const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');

const app = express();
const JWT_SECRET = "dev-secret-123456";

app.get('/api/files', (req, res) => {
  const name = req.query.name;
  const p = path.join(__dirname, 'files', name);
  res.send(fs.readFileSync(p, 'utf8'));
});

app.post('/api/exec', (req, res) => {
  exec('nslookup ' + req.body.domain, (err, out) => res.send(out));
});

function render(msg) {
  return '<p>' + msg + '</p>';
}

app.get('/hello', function (req, res) {
  res.send(render(req.query.msg));
});

app.get('/admin', (req, res) => {
  const user = jwt.verify(req.headers.authorization, JWT_SECRET, { algorithms: ['HS256', 'none'] });
  if (user.role === 'admin') res.json({ flag: process.env.FLAG });
});

app.get('/calc', (req, res) => {
  res.send(String(eval(req.query.expr)));
});

app.listen(3000);
