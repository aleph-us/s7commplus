// SPDX-License-Identifier: LGPL-3.0-or-later
#include <s7cp/Client.h>
#include <s7cp/CpuMonitor.h>
#include <s7cp/Server.h>

int main() {
    s7cp::Client client;
    s7cp::CpuMonitor monitor;
    monitor.disconnect();
    s7cp::Field block;
    block.name = "Events";
    auto& stamp = block.members.emplace_back();
    stamp.name = "Stamp";
    stamp.softType = 67;
    s7cp::Server server({block});
    s7cp::Value value;
    value.type = s7cp::ValueType::DTL;
    value.i = 1709164800123456789LL;
    server.set("Events.Stamp", value);
    if (server.get("Events.Stamp").i != value.i) return 1;
    s7cp::Alarm alarm;
    alarm.name = "Test";
    server.publishAlarm(alarm);
    return client.sessionId() == 0 ? 0 : 1;
}
