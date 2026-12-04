{ config, lib, ... }:

let
  cfg = config.services.webfold-freighter;
in
{
  options.services.webfold-freighter = {
    enable = lib.mkEnableOption "the private Freighter Cargo registry";
    package = lib.mkOption {
      type = lib.types.package;
      description = "Freighter built with the deployment's pinned Crane toolchain.";
    };
    credentialFile = lib.mkOption {
      type = lib.types.strMatching "/run/[A-Za-z0-9_./-]+";
      description = "Private runtime path of the managed, fully rendered Freighter YAML.";
    };
    credentialUnit = lib.mkOption {
      type = lib.types.strMatching "[A-Za-z0-9_.@-]+[.]service";
      description = "Existing managed service that materializes the registry configuration.";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.services.webfold-freighter = {
      description = "Webfold private Freighter Cargo registry";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" cfg.credentialUnit ];
      requires = [ cfg.credentialUnit ];
      serviceConfig = {
        ExecStart = "${lib.getExe' cfg.package "freighter"} --private-registry --config %d/config.yaml";
        LoadCredential = "config.yaml:${cfg.credentialFile}";
        DynamicUser = true;
        StateDirectory = "webfold-freighter";
        StateDirectoryMode = "0700";
        UMask = "0077";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        CapabilityBoundingSet = "";
        Restart = "on-failure";
        RestartSec = "5s";
      };
    };
  };
}
