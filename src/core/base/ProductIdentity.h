#pragma once

#include <string>

namespace pp::core {

/**
 * The names the app that links core goes by where core writes them: its per-user folders, its log file, its platform
 * log tag, the first line of its crash dumps and where an upgrade is offered. Core names no app: the app sets these
 * once at startup (SetProductIdentity); unset, the neutral defaults below apply.
 *
 * An app keeps the values it shipped with, or its users' data and logs move: the folder name is in every path
 * (AppPaths), the log file name is what "Send run logs" collects.
 */
struct ProductIdentity {
  /**
   * The per-user folder's name under the platform's config / data / cache roots (AppPaths, ProductDirBasename), the
   * `./<dir_name>-config` / `./<dir_name>-data` fallbacks without a home, and the Linux package's
   * `share/<dir_name>/assets`.
   */
  std::string dir_name = "pp";
  /** The log file's name in `{data_dir}/logs/` (LogFile::DefaultPath); its rotations are `<stem>.<n><ext>`. */
  std::string log_file_name = "pp.log";
  /** The platform log's tag (Android logcat), for the app's platform log sink. */
  std::string log_tag = "pp";
  /** A crash dump's first line (CrashDump). Readers parse the `key=value` lines, not this one. */
  std::string crash_dump_title = "pp crash dump";
  /** Where the app offers an upgrade (its releases page); "" for none. */
  std::string upgrade_url;
};

/**
 * Sets the product identity. Call once, at startup, before anything reads a path, opens the log or installs the crash
 * handler, and before other threads start: reads take no lock, so a set must not race them. An empty name keeps its
 * default (an empty folder name would put the files straight in the platform root); `upgrade_url` may be empty. Tests
 * may set it again (ResetProductIdentityForTest puts the defaults back).
 */
void SetProductIdentity(ProductIdentity identity);

/** The identity SetProductIdentity set, or the defaults. */
const ProductIdentity& CurrentProductIdentity();

/** Tests only: the defaults again. */
void ResetProductIdentityForTest();

} // namespace pp::core
