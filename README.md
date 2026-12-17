# Pixel alert review • Android prototype

This branch is a standalone build. Do not merge its tree into a server repository. No network, SMS, contacts, calendar-write or background location permission is requested.

## Behavior

The user must enable local review and grant notification access. Android grants broad notification visibility. The listener checks the posting package before reading text and processes only Google Messages notifications. On connection it checks currently active notifications. A private local SQLite queue holds matching excerpts. Date and identity are based on available notification metadata, which may change when a conversation is updated. Repeated notifications with the same sender, time and text are suppressed. Filters are heuristic. Codes and other sensitive text can slip through. Suggestions can be wrong. Content is not copied into notifications.

This is not an inbox backup. Muted, dismissed, hidden, redacted and old texts may be missed. The app can miss messages or flag outgoing snippets. Check the original thread and calendar before acting. Review missed text accepts a single manual paste. Unreviewed excerpts are pruned on the next cleanup after 30 days. Reviewed excerpts are cleared and their hashes retained until cleanup. The local database is app-private, not independently encrypted. Phone security matters. No automatic replies or calendar writes. The calendar editor receives only a user-entered title. Copy follow-up puts only a user-entered title on the clipboard.

## Build

Run java src/Filter.java for synthetic filter tests. With a JDK, Android platform 35, build tools 35.0.0 and ANDROID_HOME, run bash build.sh. The isolated test APK uses a one-time signing key. Do not use it as a permanent archive. Subsequent builds require uninstalling the test build and losing local records unless signed with the original key. Save important tasks elsewhere first.

## Acceptance and rollback

Open the app, enable review, authorize the notification listener if offered, return and refresh. Optional reminder permission shows a generic pending count. Use a benign synthetic incoming appointment reminder and verify it appears once. Check a change and a cancellation. No notification content is proof of an actual appointment or its completion. Pause and clear local data, revoke notification access and uninstall to remove. Original messages remain untouched.
