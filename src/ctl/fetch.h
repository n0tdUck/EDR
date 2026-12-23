// Bastion Endpoint Security - download helper of the software update.
#pragma once

#include <string>

namespace bastion::ctl {

// "bastionctl fetch <https-url>": writes the response body to standard output.
// Started by the agent (src/agent/updater.cpp), which verifies what it receives.
int Fetch(const std::string& address);

}  // namespace bastion::ctl
