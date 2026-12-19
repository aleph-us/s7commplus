// SPDX-License-Identifier: LGPL-3.0-or-later
#include <s7cp/Client.h>
#include <s7cp/CpuMonitor.h>
#include <s7cp/Server.h>

int main() {
    s7cp::Client client;
    s7cp::CpuMonitor monitor;
    monitor.disconnect();
    return client.sessionId() == 0 ? 0 : 1;
}
