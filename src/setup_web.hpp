#pragma once

#include <Arduino.h>
#include <WebServer.h>

struct NetworkSettings {
    char ssid[33]{};
    char password[64]{};
    char admin[65]{};
    char ip[16]{};
    char gateway[16]{};
    char mask[16]{};
};

constexpr char FirmwareVersion[] = "0.3.0";

extern NetworkSettings settings;
bool loadNetworkSettings();
bool connectNetwork();
bool stageNetworkSettings(const NetworkSettings& next);
void startSetupPortal(WebServer& web, bool previousFailed);
void pollSetupPortal();
void registerManagement(WebServer& web, bool (*localPeer)(uint32_t));
void loadManagedRules();
void pollSetupButton();
