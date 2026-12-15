// Hardened JavaScript fixture: should produce no sast-lens findings.
const { execFile } = require('child_process');

function render(element, text) {
  element.textContent = text;
}

function parse(json) {
  return JSON.parse(json);
}

function run(command, args) {
  execFile(command, args, { shell: false }, () => {});
}
