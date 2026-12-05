const vscode = require("vscode");
const { execFile } = require("child_process");
const path = require("path");

function mapSeverity(sev) {
  switch (sev) {
    case "Critical":
    case "High":
      return vscode.DiagnosticSeverity.Error;
    case "Medium":
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

function activate(context) {
  const collection = vscode.languages.createDiagnosticCollection("seven-tech-amamn");
  context.subscriptions.push(collection);

  const scanCmd = vscode.commands.registerCommand("amamn.scanWorkspace", () => {
    if (!vscode.workspace.isTrusted) {
      vscode.window.showErrorMessage(
        "Seven Tech Amamn: Refusing to scan an untrusted workspace. Trust this workspace first."
      );
      return;
    }

    const folders = vscode.workspace.workspaceFolders;
    if (!folders || folders.length === 0) {
      vscode.window.showWarningMessage("Seven Tech Amamn: Open a workspace folder first.");
      return;
    }

    const rootPath = folders[0].uri.fsPath;
    const cfg = vscode.workspace.getConfiguration("amamn");
    // Security: strictly use user/application-scoped CLI command, ignoring any workspace setting
    const inspected = cfg.inspect("cliCommand");
    const cli = (inspected && inspected.globalValue) || "seven-tech-amamn";
    const offline = Boolean(cfg.get("offline", false));

    const args = ["scan", "--path", rootPath, "--format", "json"];
    if (offline) args.push("--offline");

    vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: "Seven Tech Amamn: Scanning workspace...",
        cancellable: false,
      },
      () =>
        new Promise((resolve) => {
          execFile(cli, args, { maxBuffer: 10 * 1024 * 1024 }, (err, stdout, stderr) => {
            if (err && !stdout) {
              vscode.window.showErrorMessage(`Seven Tech Amamn failed: ${stderr || err.message}`);
              resolve();
              return;
            }
            try {
              const report = JSON.parse(stdout);
              collection.clear();
              const byFile = new Map();

              for (const f of report.findings || []) {
                if (!f.location || f.location.startsWith("http")) continue;
                const fullPath = path.resolve(rootPath, f.location);
                const lineIdx = Math.max(0, (f.line || 1) - 1);
                const range = new vscode.Range(lineIdx, 0, lineIdx, 120);
                const diag = new vscode.Diagnostic(
                  range,
                  `[${f.cwe}] ${f.message} — ${f.recommendation}`,
                  mapSeverity(f.severity)
                );
                diag.source = `Seven Tech Amamn (${f.module})`;
                diag.code = f.check;

                if (!byFile.has(fullPath)) byFile.set(fullPath, []);
                byFile.get(fullPath).push(diag);
              }

              for (const [filePath, diags] of byFile.entries()) {
                collection.set(vscode.Uri.file(filePath), diags);
              }

              vscode.window.showInformationMessage(
                `Seven Tech Amamn: Score ${report.security_score}/100 (${report.findings_count} findings).`
              );
            } catch (parseErr) {
              vscode.window.showErrorMessage(`Seven Tech Amamn: Invalid JSON output (${parseErr.message})`);
            }
            resolve();
          });
        })
    );
  });

  const clearCmd = vscode.commands.registerCommand("amamn.clearDiagnostics", () => {
    collection.clear();
  });

  context.subscriptions.push(scanCmd, clearCmd);
}

function deactivate() {}

module.exports = { activate, deactivate };
