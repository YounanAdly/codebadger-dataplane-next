import { exec } from "node:child_process";

export function renderPage(userInput: string): void {
  document.body.innerHTML = userInput;
}

export function runCommand(command: string): void {
  exec(command, () => undefined);
}

export function evaluate(expression: string): unknown {
  return eval(expression);
}
