#pragma once
#include "agk/netinfo.h"

namespace agk::detail {
void sortInterfaces(std::vector<NetInterface>& v);
bool resolveMac(const NetInterface& itf, const IpAddr& ip, MacAddr& mac); // ARP
void netInit();
} // namespace agk::detail
