{ config, lib, pkgs, ... }:

let
  cfg = config.services.sentinel;
in
{
  options.services.sentinel = {
    enable = lib.mkEnableOption "Sentinel, a lightweight security monitor";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "sentinel built from this flake";
      description = "The Sentinel package to run.";
    };

    args = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "watch" ];
      example = [ "dashboard" "--canary" "/home/alice/Documents" ];
      description = ''
        Command and flags for the service. Run either `watch` or `dashboard`,
        not both: the dashboard runs the monitors itself.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    systemd.services.sentinel = {
      description = "Sentinel security monitor";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      # The allowlist lives here. To change it for the service:
      #   sudo SENTINEL_HOME=/var/lib/sentinel sentinel fw allow APP
      environment.SENTINEL_HOME = "/var/lib/sentinel";
      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} ${lib.escapeShellArgs cfg.args}";
        StateDirectory = "sentinel";
        Restart = "on-failure";
        RestartSec = 5;
        # Runs as root without sandboxing on purpose: it needs every process in
        # /proc, bpf(), perf_event_open, netlink, and SIGSTOP for --freeze.
      };
    };
  };
}
