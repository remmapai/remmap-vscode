const { runTests } = require("@vscode/test-electron");
const path = require("path");
(async () => {
  try {
    await runTests({
      vscodeExecutablePath: "/Applications/Visual Studio Code.app/Contents/MacOS/Code",
      extensionDevelopmentPath: process.env.EXT_DIR ? path.resolve(process.env.EXT_DIR) : path.resolve(__dirname, ".."),
      extensionTestsPath: path.resolve(__dirname, process.env.SUITE || "suite.js"),
      launchArgs: [
        path.resolve(__dirname, "fixture"),
        "--user-data-dir", process.env.USER_DATA_DIR || path.resolve(__dirname, "..", "..", "vscode-user-data"),
        "--extensions-dir", path.resolve(__dirname, "..", "..", "vscode-extensions"),
        "--disable-workspace-trust",
        "--skip-welcome", "--skip-release-notes",
      ],
    });
  } catch (e) {
    console.error("INTEGRATION_FAILED", e);
    process.exit(1);
  }
})();
