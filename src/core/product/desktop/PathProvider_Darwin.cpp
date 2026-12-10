#if defined(__APPLE__)

#include "core/product/internal/desktop/PathProviderImpl.h"

#include "core/product/DeploymentProfile.h"
#include "core/product/internal/ExecutablePath.h"

#include <filesystem>

namespace pp::core::desktop {

std::string ConfigDirImpl() {
  const std::string product = ProductDirBasename();
  const std::string home = HomeDir();
  if (!home.empty()) {
    return (std::filesystem::path(home) / "Library" / "Application Support" / product).string();
  }
  return "./" + product + "-config";
}

std::string DataDirImpl(const std::string& override_path) {
  if (!override_path.empty()) {
    return ExpandHome(override_path);
  }
  const std::string product = ProductDirBasename();
  const std::string home = HomeDir();
  if (!home.empty()) {
    return (std::filesystem::path(home) / "Library" / "Application Support" / product / "data").string();
  }
  return "./" + product + "-data";
}

std::string CacheDirImpl(const std::string& data_dir) {
  const std::string product = ProductDirBasename();
  const std::string home = HomeDir();
  if (!home.empty()) {
    return (std::filesystem::path(home) / "Library" / "Caches" / product).string();
  }
  return (std::filesystem::path(data_dir) / "cache").string();
}

std::string PackagedBundleAssetsDirImpl() {
  const auto exe = ExecutablePath();
  if (exe.empty()) {
    return "assets";
  }
  return (exe.parent_path().parent_path() / "Resources" / "assets").lexically_normal().string();
}

} // namespace pp::core::desktop

#endif
