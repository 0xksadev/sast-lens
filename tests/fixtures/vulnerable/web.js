// Deliberately vulnerable JavaScript fixture for sast-lens tests. Do not use.
const { exec } = require('child_process');

function render(userHtml) {
  document.getElementById('app').innerHTML = userHtml;
}

function evaluate(expr) {
  return eval(expr);
}

function run(cmd) {
  exec(`ls ${cmd}`, (err, out) => console.log(out));
}
