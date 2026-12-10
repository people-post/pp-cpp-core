#if !defined(_WIN32) && !defined(__APPLE__)

#include "core/product/internal/desktop/PathProviderImpl.h"

#include "core/product/DeploymentProfile.h"
#include "core/product/internal/ExecutablePath.h"

#include <filesystem>

namespace pp::core::desktop {

std::string ConfigDirImpl() {
  const std::string product = ProductDirBasename();
  if (const std::string xdg = ReadEnv("XDG_CONFIG_HOME"); !xdg.empty()) {
    return (std::filesystem::path(xdg) / product).string();
  }
  const std::string home = HomeDir();
  if (!home.empty()) {
    return (std::filesystem::path(home) / ".config" / product).string();
  }
  return "./" + product + "-config";
}

std::string DataDirImpl(const std::string& override_path) {
  if (!override_path.empty()) {
    return ExpandHome(override_path);
  }
  const std::string product = ProductDirBasename();
  if (const std::string xdg = ReadEnv("XDG_DATA_HOME"); !xdg.empty()) {
    return (std::filesystem::path(xdg) / product).string();
  }
  const std::string home = HomeDir();
  if (!home.empty()) {
    return (std::filesystem::path(home) / ".local" / "share" / product).string();
  }
  return "./" + product + "-data";
}

std::string CacheDirImpl(const std::string& data_dir) {
  const std::string product = ProductDirBasename();
  if (const std::string xdg = ReadEnv("XDG_CACHE_HOME"); !xdg.empty()) {
    return (std::filesystem::path(xdg) / product).string();
  }
  return (std::filesystem::path(data_dir) / "cache").string();
}

std::string PackagedBundleAssetsDirImpl() {
  const auto exe = ExecutablePath();
  if (exe.empty()) {
    return "assets";
  }
  return (exe.parent_path().parent_path() / "share" / ProductDirBasename() / "assets").lexically_normal().string();
}

} // namespace pp::core::desktop

#endif
