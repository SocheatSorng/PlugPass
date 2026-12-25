// Is this PC in use over Remote Desktop? Connecting remotely puts the PC's own screen back at sign-in; a
// tile that signed in there would take the session back and drop the remote connection.
#pragma once

enum class Sessions
{
    None,     // nobody's session is anywhere but on this PC's screen
    Away,     // someone is signed in, but their session is on no screen (switched user, a remote
              // connection that ended, or one still being set up)
    Remote,   // a Remote Desktop connection is in use or being signed in to
    Unknown,  // can't tell yet, or this sign-in screen isn't the one on the PC's own display
};

// Asks Windows now (local calls only, no drive or network access).
Sessions LookAtSessions();
