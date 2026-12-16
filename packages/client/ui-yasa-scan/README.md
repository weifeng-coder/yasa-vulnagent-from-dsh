# YASA repository review panel

Choose a directory on the DSH host using the existing Workspace directory chooser. The chosen directory becomes a Workspace and fills the editable review draft. In the browser chooser, use **Edit path** to enter a path directly; on WSL, Windows drives are typically under `/mnt`.

**Open review session** copies the draft to the new Session's chat composer. Neither selecting a folder nor opening the Session submits a message. The home shortcut opens the same review panel.

## Model Experience

Directory selection and draft preparation make no model request. The person must send the draft through the ordinary chat composer. The default draft asks for defensive static review and remediation, without modifying the repository.

#### KV Cache effect

None until a message is sent through the composer.

## Known Limitations and Deferred Work

The picker follows the host's filesystem and permissions; it cannot browse the browser computer's files unless the host can also access them.
