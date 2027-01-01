[简体中文](隐身模式与权限.md) · **English**

# Invisible Mode and Permissions

## Administrator Privileges

OpenSysView can start with standard privileges; the following scenarios usually require administrator privileges:

- Accessing protected processes, kernel objects, or system-level handles
- Modifying system settings such as services, scheduled tasks, startup items, firewall, or Defender
- Writing memory of high-privilege processes, loading/unloading drivers, or performing other high-privilege operations

Privilege switching entry points:

- Menu **File → Run as Administrator**
- Startup/run privilege options in Settings

If UAC is denied or cancelled, the operation is treated as cancelled and the program keeps its current privileges. Operations requiring higher privileges return explicit errors rather than failing silently.

## Invisible Mode

**File → Run in Invisible Mode** launches an invisible instance:

1. Copies itself to `%TEMP%` under a random 16-hex-digit filename `*.exe`.
2. Starts the copy with the `--hidden-instance` marker and exits the current instance.
3. On startup, the copy detects that the executable path is under `%TEMP%` and enters Invisible Mode automatically.
4. The invisible instance uses a random window title and highlights the invisible state in the toolbar/menu.
5. The temporary copy index is written atomically, and stale copy records are cleaned up on later launches.

### Behavior in Invisible Mode

- **Does not modify system settings**: Invisible Mode does not enable startup with Windows, change Explorer context menus, or other system integration settings; related settings are unavailable or have no effect in Invisible Mode.
- **Cannot switch back to normal mode directly**: close the invisible instance and reopen the program from its original directory; triggering Invisible Mode again only indicates that the current instance is already in Invisible Mode.
- **Privilege switching keeps Invisible Mode**: restarting as administrator or restarting the process from an invisible instance starts from the same temporary path, preserving Invisible Mode.
- **Replace-and-restart**: after restarting or elevating, the app waits for the new instance window to become ready before continuing.

### Current Limitations

- After exiting an invisible instance, temporary copies are handled by index management and cleanup on subsequent launches; to clean up immediately, close the program and manually delete the corresponding random copy file under `%TEMP%`.
- If system policy or security software restricts execution from temp directories, the invisible copy may fail to start; check the related logs and policies.

## Single Instance and Restart

- Single-instance mode uses a local mutex to ensure only one instance runs per session; launching again notifies the existing window and exits.
- Replace-and-restart or invisible instances keep the mutex continuous via `join_existing` to avoid duplicate instances during restart.
- Invisible Mode does not affect the original instance's configuration or data; all configuration remains in `%APPDATA%\OpenSysView`.
- If changing appearance settings prompts for a restart, you can restart immediately to apply the new font/scale/theme settings.
