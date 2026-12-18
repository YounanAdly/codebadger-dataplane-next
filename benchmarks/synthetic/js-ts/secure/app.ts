import { execFile } from "node:child_process";

export function renderPage(userInput: string): void {
  document.body.textContent = userInput;
}

export function runCommand(argument: string): void {
  execFile("printf", ["%s", argument], () => undefined);
}

export function parseJson(expression: string): unknown {
  return JSON.parse(expression);
}
