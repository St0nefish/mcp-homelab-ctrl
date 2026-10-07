{
  description = "hlctrl-priv: the root-run node helper, and its NixOS module";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default ];
      };
      # The only place the toolchain is named is rust-toolchain.toml.
      toolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
      rustPlatform = pkgs.makeRustPlatform {
        cargo = toolchain;
        rustc = toolchain;
      };
      manifest = builtins.fromTOML (builtins.readFile ./Cargo.toml);

      hlctrl-priv = rustPlatform.buildRustPackage {
        pname = "hlctrl-priv";
        version = manifest.workspace.package.version;
        src = pkgs.lib.cleanSourceWith {
          src = ./.;
          filter = path: type:
            let rel = pkgs.lib.removePrefix (toString ./. + "/") (toString path);
            in !(builtins.elem rel [ "archive" "docs" "integration" "docker" "packaging" ".gitea" ]);
        };
        cargoLock.lockFile = ./Cargo.lock;
        cargoBuildFlags = [ "-p" "hlctrl-priv" ];
        cargoTestFlags = [ "-p" "hlctrl-priv" ];
        doCheck = false; # CI runs the tests; some need tmpfs, docker or root
        meta.mainProgram = "hlctrl-priv";
      };
    in
    {
      packages.${system} = {
        inherit hlctrl-priv;
        default = hlctrl-priv;
      };

      nixosModules.hlctrl-priv = { config, lib, pkgs, ... }:
        let
          cfg = config.services.hlctrl-priv;
          tomlFormat = pkgs.formats.toml { };
          rendered = tomlFormat.generate "hlctrl-policy-unchecked.toml"
            (cfg.policy // { peer_uid = cfg.uid; });
          readUnit = name: builtins.readFile ./packaging/systemd/${name};
          tmpfilesRules = lib.filter (l: l != "")
            (lib.splitString "\n" (readUnit "hlctrl-priv.tmpfiles.conf"));
          sshdMatch = builtins.replaceStrings
            [ "/usr/local/libexec/hlctrl-priv" ]
            [ "${cfg.package}/bin/hlctrl-priv" ]
            (builtins.readFile ./packaging/sshd/50-hlctrl.conf);
          # An address or CIDR range: what sshd's from= takes, and nothing that
          # could end the quoted option.
          isSourceRange = r: builtins.match "[0-9A-Fa-f.:/]+" r != null;
          keyOptions = "restrict,from=\"${lib.concatStringsSep "," cfg.allowedSourceRanges}\"";
        in
        {
          options.services.hlctrl-priv = {
            enable = lib.mkEnableOption "the hlctrl-priv privileged node helper";

            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.hlctrl-priv;
              defaultText = lib.literalExpression "hlctrl-priv from this flake";
              description = "The hlctrl-priv package.";
            };

            uid = lib.mkOption {
              type = lib.types.int;
              description = "uid of the hlctrl user; also written to the policy as peer_uid.";
            };

            authorizedKeys = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              description = ''
                Public keys of the controller. Each is installed prefixed with
                `restrict,from="<allowedSourceRanges>"`.
              '';
            };

            allowedSourceRanges = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              example = [ "192.168.1.0/24" "100.64.0.0/10" ];
              description = ''
                Addresses and CIDR ranges the controller connects from, written
                into each key's `from=` option: a key used from anywhere else is
                refused. Required, with no default; typically the LAN plus the
                Tailnet (`100.64.0.0/10`).
              '';
            };

            policy = lib.mkOption {
              type = tomlFormat.type;
              description = ''
                The node policy, rendered to /etc/hlctrl/policy.toml (root-owned, 0444, a
                regular file). `peer_uid` is set from `uid`.
              '';
            };

            registryAuthFile = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              example = "/run/secrets/hlctrl-docker-config.json";
              description = ''
                Absolute runtime path of a docker config.json holding registry auth for
                compose pulls (sops-nix, agenix, ...). /root/.docker/config.json links to
                it. A string, not a path, so the secret never enters the store.
              '';
            };
          };

          config = lib.mkIf cfg.enable {
            assertions = [
              {
                assertion = (config.boot.kernel.sysctl."fs.protected_hardlinks" or 1) != 0;
                message = "hlctrl-priv needs fs.protected_hardlinks to be 1.";
              }
              {
                assertion = cfg.registryAuthFile == null || lib.hasPrefix "/" cfg.registryAuthFile;
                message = "services.hlctrl-priv.registryAuthFile must be an absolute path.";
              }
              {
                assertion = cfg.allowedSourceRanges != [ ];
                message = "services.hlctrl-priv.allowedSourceRanges must name at least one address or range.";
              }
              {
                assertion = lib.all isSourceRange cfg.allowedSourceRanges;
                message = "services.hlctrl-priv.allowedSourceRanges entries must be addresses or CIDR ranges.";
              }
            ];

            users.groups.hlctrl.gid = cfg.uid;
            users.users.hlctrl = {
              isSystemUser = true;
              uid = cfg.uid;
              group = "hlctrl";
              home = "/var/lib/hlctrl";
              createHome = true;
              # sshd runs ForceCommand through the login shell (`<shell> -c`),
              # so the shell must be one; the Match block decides what runs.
              shell = "/bin/sh";
              hashedPassword = "!";
              openssh.authorizedKeys.keys =
                map (k: "${keyOptions} ${k}") cfg.authorizedKeys;
            };

            services.openssh.extraConfig = sshdMatch;

            boot.kernel.sysctl."fs.protected_hardlinks" = lib.mkDefault 1;

            environment.etc."hlctrl/policy.toml" = {
              # Built through the helper's own validator, so an invalid `policy` fails the
              # build. The sandbox has no node: the owner and host checks cannot apply.
              source = pkgs.runCommand "hlctrl-policy.toml" { } ''
                ${cfg.package}/bin/hlctrl-priv check-policy ${rendered} --no-owner-check --no-host-check
                cp ${rendered} $out
              '';
              mode = "0444";
              user = "root";
              group = "root";
            };

            systemd.units."hlctrl-priv.socket" = {
              text = readUnit "hlctrl-priv.socket";
              wantedBy = [ "sockets.target" ];
            };
            systemd.units."hlctrl-priv@.service".text = builtins.replaceStrings
              [ "/usr/local/libexec/hlctrl-priv" ]
              [ "${cfg.package}/bin/hlctrl-priv" ]
              (readUnit "hlctrl-priv@.service");

            systemd.tmpfiles.rules = tmpfilesRules
              ++ lib.optionals (cfg.registryAuthFile != null) [
                "d /root/.docker 0700 root root -"
                "L+ /root/.docker/config.json - - - - ${cfg.registryAuthFile}"
              ];
          };
        };

      checks.${system} = {
        inherit hlctrl-priv;
        # The sample policy must pass the helper's own validation.
        policy-example = pkgs.runCommand "hlctrl-policy-example-check" { } ''
          ${hlctrl-priv}/bin/hlctrl-priv check-policy ${./packaging/policy.example.toml} --no-owner-check --no-host-check
          touch $out
        '';
      };
    };
}
