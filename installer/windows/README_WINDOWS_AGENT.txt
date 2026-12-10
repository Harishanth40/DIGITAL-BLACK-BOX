DIGITAL BLACK BOX — STANDALONE WINDOWS MONITORING AGENT (v2.1.1)
================================================================

SECURITY, PRIVACY & ISOLATION GUARANTEES
- This archive contains ZERO secrets, ZERO .env files, ZERO local databases,
  ZERO Flask/server dashboard modules, and ZERO customer credentials.
- Explicit informed monitoring consent is required before installation or
  telemetry collection.
- Cloud synchronization and logon startup remain DISABLED unless you explicitly
  request them (-PairingCode + -SupabaseUrl, or -EnableStartup).
- Custom -InstallDir installations use isolated, install-path-scoped Scheduled
  Task and Startup names so they never overwrite or remove another installation.

QUICK INSTALL (WINDOWS POWERSHELL)
1. Extract this archive into a temporary folder (e.g. .\dbb-installer).
2. Run the guided installer (prompts for explicit monitoring consent):

   powershell -ExecutionPolicy Bypass -File .\dbb-installer\install_agent.ps1

3. To install, pair with a single-use code, and register logon startup:

   powershell -ExecutionPolicy Bypass -File .\dbb-installer\install_agent.ps1 `
     -SupabaseUrl "https://YOUR_PROJECT_REF.supabase.co" `
     -PairingCode "YOUR-SINGLE-USE-CODE" `
     -DeviceLabel "My-Workstation" `
     -EnableStartup `
     -StartNow

OPTIONAL STANDALONE EXECUTABLE BUILD
- Requires PyInstaller (`pip install pyinstaller`):

   powershell -ExecutionPolicy Bypass -File .\dbb-installer\packaging\build_agent_exe.ps1

CLEAN UNINSTALLATION
- Stop agent, remove startup task, and remove program files (keeps local data):

   powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\DigitalBlackBox\Agent\uninstall_agent.ps1"

- Also permanently remove local SQLite buffer and device credentials:

   powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\DigitalBlackBox\Agent\uninstall_agent.ps1" -PurgeData
