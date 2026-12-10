#pragma once

namespace pp::core {

/**
 * An environment variable that was renamed: the value of `name` when it is set and not empty, else the value of
 * `old_name` (the name it had before) — with one warning per old name per process, on the "Env" logger, naming the
 * new one (never the value: it may be a PIN). nullptr when neither is set to a non-empty value. The old names are
 * read only so existing setups keep working; a later release drops them.
 */
const char* ReadRenamedEnv(const char* name, const char* old_name);

} // namespace pp::core
