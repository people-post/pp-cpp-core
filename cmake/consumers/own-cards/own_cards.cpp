// Includes only OwnCards.h and names the resolver: OwnCards.h brought it in 7.24, so it still does (see CMakeLists.txt).
#include "core/people/OwnCards.h"

#include <type_traits>

static_assert(std::is_class_v<pp::core::AccountKeyResolver>, "OwnCards.h no longer brings AccountKeyResolver");
static_assert(std::is_class_v<pp::core::OwnCards>);
