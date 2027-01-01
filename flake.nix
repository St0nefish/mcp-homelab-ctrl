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
            in !(builtins.elem rel [ "archive" "docs" "integration" "docker" "packaging" ".github" ]);
        };
        cargoLock.lockFile = ./Cargo.lock;
        cargoBuildFlags = [ "-p" "hlctrl-priv" ];
        cargoTestFlags = [ "-p" "hlctrl-priv" ];
        doCheck = false; # CI runs the tests; some need tmpfs, docker or root
        meta.mainProgram = "hlctrl-priv";
      };

      # The CLI and the server, for the VM test: they are not installed from here, so they are
      # built to be done soon, not to run fast.
      controller = hlctrl-priv.overrideAttrs (_: {
        pname = "hlctrl-controller";
        cargoBuildFlags = [ "-p" "hlctrl-cli" "-p" "hlctrl-mcp" ];
        CARGO_PROFILE_RELEASE_OPT_LEVEL = "0";
        CARGO_PROFILE_RELEASE_LTO = "off";
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "256";
      });
    in
    {
      packages.${system} = {
        inherit hlctrl-priv;
        default = hlctrl-priv;
      };

      nixosModules.hlctrl-priv = { config, lib, pkgs, ... }:
        let
          cfg = config.services.hlctrl-priv;
          yamlFormat = pkgs.formats.yaml { };
          rendered = yamlFormat.generate "hlctrl-policy-unchecked.yaml"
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
          # Nothing that systemd would treat as a specifier, quote or separator.
          isPlainPath = p: builtins.match "/[A-Za-z0-9._@+/-]+" p != null;
          policyPathLine = "Environment=HLCTRL_POLICY_PATH=${cfg.policyPath}";
          policyRepoUrlLine = "Environment=HLCTRL_CONFIG_URL=${cfg.policyRepoUrl}";
          configDirLine = "Environment=HLCTRL_CONFIG_DIR=${cfg.configDir}";
          # One non-blank allowed_signers line; a newline would smuggle in another.
          isSignerLine = l: !(lib.hasInfix "\n" l) && !(lib.hasInfix "\r" l)
            && builtins.match "[[:space:]]*" l == null;
          # A line `ssh-keygen` reads as a key: not blank, not a `#` comment.
          isKeyLine = l: builtins.match "[[:space:]]*" l == null
            && builtins.match "[[:space:]]*#.*" l == null;
          # A URL helper-side `RepoUrl` accepts, without what systemd would
          # treat as a specifier, quote or separator.
          isRepoUrl = u: builtins.match "(https|ssh|file)://[A-Za-z0-9._@+:/-]+" u != null;
          envLines =
            lib.optional (cfg.policyPath != null) policyPathLine
            ++ lib.optional (cfg.policyRepoUrl != null) policyRepoUrlLine
            ++ lib.optional (cfg.configDir != null) configDirLine;
          serviceText = builtins.replaceStrings
            ([ "/usr/local/libexec/hlctrl-priv" ]
              ++ lib.optional (envLines != [ ]) "[Service]\n")
            ([ "${cfg.package}/bin/hlctrl-priv" ]
              ++ lib.optional (envLines != [ ])
                "[Service]\n${lib.concatStringsSep "\n" envLines}\n")
            (readUnit "hlctrl-priv@.service");
        in
        {
          imports = [
            (lib.mkRemovedOptionModule [ "services" "hlctrl-priv" "configRepoUrl" ]
              "Use services.hlctrl-priv.policyRepoUrl: the node policy lives in the homelab-state repo.")
          ];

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
              type = lib.types.nullOr yamlFormat.type;
              default = null;
              description = ''
                The node policy, rendered to /etc/hlctrl/policy.yaml (root-owned, 0444, a
                regular file). `peer_uid` is set from `uid`. Exactly one of `policy` and
                `policyPath` must be set.
              '';
            };

            policyPath = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              example = "/var/lib/hlctrl-config/nodes/host-1/policy.yaml";
              description = ''
                Absolute path of a policy file the helper reads at run time instead of
                /etc/hlctrl/policy.yaml, set as HLCTRL_POLICY_PATH on the service. Nothing
                is installed or validated at build time: the file and every directory
                above it must be root-owned and not group- or other-writable, and the
                file must carry `peer_uid` equal to `uid`. A string, so the file never
                enters the store. Exactly one of `policy` and `policyPath` must be set.
              '';
            };

            policyRepoUrl = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              example = "https://git.example.org/me/homelab-state.git";
              description = ''
                URL (https://, ssh:// or file://) of the homelab-state repo, which holds
                the node policies at `nodes/<host>/policy.yaml`; set as
                HLCTRL_CONFIG_URL on the service. When set and no clone exists, the
                helper's `policy.sync` clones the repo itself (shallow, sparse to
                `nodes/<host>/`, root-owned) into `configDir`, using the git
                credentials file /root/.config/git/credentials-hlctrl-config, which the
                operator provisions (agenix and sops-nix symlinks are accepted) and
                which holds a read-only token for the repo.
                `policyPath` must be `<configDir>/nodes/<host>/policy.yaml`; the host is
                taken from it. An existing clone is never touched. Requires `policyPath`.
              '';
            };

            configDir = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              example = "/var/lib/hlctrl-config";
              description = ''
                Directory of the homelab-state clone, set as HLCTRL_CONFIG_DIR on the service.
                The helper's default, when null, is /var/lib/hlctrl-config.
              '';
            };

            policySigners = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              example = [
                "ops@example.org namespaces=\"git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA..."
              ];
              description = ''
                SSH keys whose signed commits endorse the node policy, one
                `allowed_signers` line each (`<principal> namespaces="git"
                <key type> <base64 key>`), rendered to /etc/hlctrl/allowed_signers
                (root-owned, 0644, a regular file). With the file present,
                `policy.sync` installs a fetched commit only when the
                `nodes/<host>/` content is endorsed by a valid signature from one of
                these keys; several lines let an old and a new key overlap during
                rotation. Empty leaves the file out and verification off. `openssh`
                is added to the system packages (the helper runs ssh-keygen from
                /run/current-system/sw/bin). Requires `policyRepoUrl`.
              '';
            };

            k3sCredentials = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = ''
                Mint the helper's k3s credentials under /root/.config/hlctrl and renew them
                every 30 minutes (hlctrl-k3s-kubeconfig.timer), from the service accounts of
                packaging/k3s, which a cluster admin applies. For a node whose policy has a
                `kubernetes` section.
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
              {
                assertion = (cfg.policy == null) != (cfg.policyPath == null);
                message = "services.hlctrl-priv: set exactly one of policy and policyPath.";
              }
              {
                assertion = cfg.policyPath == null || isPlainPath cfg.policyPath;
                message = "services.hlctrl-priv.policyPath must be an absolute path of letters, digits and ._@+/-.";
              }
              {
                # Fails if the unit template ever loses the section the line goes into.
                assertion = cfg.policyPath == null || lib.hasInfix policyPathLine serviceText;
                message = "services.hlctrl-priv: could not add HLCTRL_POLICY_PATH to hlctrl-priv@.service.";
              }
              {
                assertion = cfg.policyRepoUrl == null || isRepoUrl cfg.policyRepoUrl;
                message = "services.hlctrl-priv.policyRepoUrl must be an https://, ssh:// or file:// URL of letters, digits and ._@+:/-.";
              }
              {
                assertion = cfg.configDir == null || isPlainPath cfg.configDir;
                message = "services.hlctrl-priv.configDir must be an absolute path of letters, digits and ._@+/-.";
              }
              {
                assertion = cfg.policyRepoUrl == null || cfg.policyPath != null;
                message = "services.hlctrl-priv.policyRepoUrl needs policyPath (the clone holds the policy file).";
              }
              {
                # The helper takes the host from the policy path and refuses a
                # first clone, or an existing clone elsewhere, when it is not here.
                assertion = cfg.policyRepoUrl == null || cfg.policyPath == null
                  || builtins.match
                    "${lib.escapeRegex (if cfg.configDir != null then cfg.configDir else "/var/lib/hlctrl-config")}/nodes/[A-Za-z0-9_-][A-Za-z0-9._-]*/policy[.]yaml"
                    cfg.policyPath != null;
                message = "services.hlctrl-priv.policyPath must be <configDir>/nodes/<host>/policy.yaml (configDir defaults to /var/lib/hlctrl-config) when policyRepoUrl is set.";
              }
              {
                assertion = (cfg.policyRepoUrl == null && cfg.configDir == null)
                  || lib.hasInfix "HLCTRL_CONFIG_" serviceText;
                message = "services.hlctrl-priv: could not add HLCTRL_CONFIG_* to hlctrl-priv@.service.";
              }
              {
                # policy.sync is what verifies the signatures; without the repo mode
                # nothing would read the file.
                assertion = cfg.policySigners == [ ] || cfg.policyRepoUrl != null;
                message = "services.hlctrl-priv.policySigners needs policyRepoUrl (policy.sync verifies the signatures).";
              }
              {
                assertion = lib.all isSignerLine cfg.policySigners;
                message = "services.hlctrl-priv.policySigners entries must be single, non-blank allowed_signers lines.";
              }
              {
                # The helper refuses a file with no key line (only comments) on every sync.
                assertion = cfg.policySigners == [ ] || lib.any isKeyLine cfg.policySigners;
                message = "services.hlctrl-priv.policySigners needs at least one key line, not only # comments.";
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

            # policy.sync runs /run/current-system/sw/bin/git in the policyPath clone, and
            # /run/current-system/sw/bin/ssh-keygen to verify signed commits.
            environment.systemPackages = lib.optional (cfg.policyPath != null) pkgs.git
              ++ lib.optional (cfg.policySigners != [ ]) pkgs.openssh;

            # A regular file (a mode is set, so it is copied, not linked): the helper
            # refuses a pin that is not root-owned and plain.
            environment.etc."hlctrl/allowed_signers" = lib.mkIf (cfg.policySigners != [ ]) {
              text = lib.concatStringsSep "\n" cfg.policySigners + "\n";
              mode = "0644";
              user = "root";
              group = "root";
            };

            environment.etc."hlctrl/policy.yaml" = lib.mkIf (cfg.policy != null) {
              # Built through the helper's own validator, so an invalid `policy` fails the
              # build. The sandbox has no node: the owner and host checks cannot apply.
              source = pkgs.runCommand "hlctrl-policy.yaml" { } ''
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
            # policyPath: the same setting as the Ansible role's 20-policy-path.conf drop-in.
            systemd.units."hlctrl-priv@.service".text = serviceText;

            systemd.services.hlctrl-k3s-kubeconfig = lib.mkIf cfg.k3sCredentials {
              description = "Renew the node helper's k3s credentials";
              after = [ "k3s.service" ];
              wantedBy = [ "multi-user.target" ];
              path = [ config.services.k3s.package pkgs.coreutils ];
              unitConfig.StartLimitIntervalSec = 0;
              serviceConfig = {
                Type = "oneshot";
                ExecStart = "${pkgs.runtimeShell} ${./packaging/k3s/renew-kubeconfig.sh} read deploy";
                Restart = "on-failure";
                RestartSec = 15;
              };
            };
            systemd.timers.hlctrl-k3s-kubeconfig = lib.mkIf cfg.k3sCredentials {
              wantedBy = [ "timers.target" ];
              timerConfig = { OnBootSec = "2min"; OnUnitActiveSec = "30min"; };
            };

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
          ${hlctrl-priv}/bin/hlctrl-priv check-policy ${./packaging/policy.example.yaml} --no-owner-check --no-host-check
          touch $out
        '';
        # A node with a real k3s, read through ssh and the helper. Boots a VM: needs /dev/kvm.
        k3s-node = import ./packaging/tests/k3s-node.nix {
          inherit pkgs controller;
          module = self.nixosModules.hlctrl-priv;
        };
        # Eval only: the module's two policy modes and their exclusivity. Nothing is built.
        module-policy-modes =
          let
            lib = nixpkgs.lib;
            eval = extra: (lib.nixosSystem {
              inherit system;
              modules = [
                self.nixosModules.hlctrl-priv
                {
                  boot.isContainer = true;
                  system.stateVersion = "25.05";
                  services.hlctrl-priv = {
                    enable = true;
                    uid = 950;
                    allowedSourceRanges = [ "192.0.2.0/24" ];
                  } // extra;
                }
              ];
            }).config;
            failed = c: map (a: a.message) (lib.filter (a: !a.assertion) c.assertions);
            hasEnv = c: lib.hasInfix "HLCTRL_POLICY_PATH"
              c.systemd.units."hlctrl-priv@.service".text;
            path = "/var/lib/hlctrl-config/nodes/test/policy.yaml";
            inline = eval { policy = { version = 1; }; };
            atPath = eval { policyPath = path; };
            url = "https://git.example.org/me/homelab-state.git";
            bootstrapped = eval {
              policyPath = path;
              policyRepoUrl = url;
              configDir = "/var/lib/hlctrl-config";
            };
            signer = "ops@example.org namespaces=\"git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
            signed = eval {
              policyPath = path;
              policyRepoUrl = url;
              policySigners = [ signer signer ];
            };
            results = {
              "bootstrap: no assertion fails" = failed bootstrapped == [ ];
              "bootstrap: HLCTRL_CONFIG_URL set" = lib.hasInfix "Environment=HLCTRL_CONFIG_URL=${url}\n"
                bootstrapped.systemd.units."hlctrl-priv@.service".text;
              "bootstrap: HLCTRL_CONFIG_DIR set" = lib.hasInfix "Environment=HLCTRL_CONFIG_DIR=/var/lib/hlctrl-config\n"
                bootstrapped.systemd.units."hlctrl-priv@.service".text;
              "bootstrap: HLCTRL_POLICY_PATH kept" = lib.hasInfix "Environment=HLCTRL_POLICY_PATH=${path}\n"
                bootstrapped.systemd.units."hlctrl-priv@.service".text;
              "policyRepoUrl without policyPath: refused" =
                failed (eval { policy = { version = 1; }; policyRepoUrl = url; }) != [ ];
              "removed configRepoUrl: refused, naming policyRepoUrl" =
                lib.any (m: lib.hasInfix "services.hlctrl-priv.policyRepoUrl" m)
                  (failed (eval { policyPath = path; configRepoUrl = url; }));
              "bad policyRepoUrl: refused" =
                failed (eval { policyPath = path; policyRepoUrl = "git@example.org:me/r.git"; }) != [ ];
              "bootstrap: default configDir accepted" =
                failed (eval { policyPath = path; policyRepoUrl = url; }) == [ ];
              "bootstrap: policyPath outside configDir: refused" =
                failed (eval { policyPath = path; policyRepoUrl = url; configDir = "/srv/cfg"; }) != [ ];
              "bootstrap: policyPath not under nodes/<host>: refused" =
                failed (eval { policyPath = "/var/lib/hlctrl-config/policy.yaml"; policyRepoUrl = url; }) != [ ];
              "bootstrap: policy.yml name: refused" =
                failed (eval { policyPath = "/var/lib/hlctrl-config/nodes/test/policy.yml"; policyRepoUrl = url; }) != [ ];
              "bootstrap: non-YAML policy name: refused" =
                failed (eval { policyPath = "/var/lib/hlctrl-config/nodes/test/policy.conf"; policyRepoUrl = url; }) != [ ];
              "bootstrap: custom configDir accepted" =
                failed (eval { policyPath = "/srv/cfg/nodes/a.b/policy.yaml"; policyRepoUrl = url; configDir = "/srv/cfg"; }) == [ ];
              "policySigners without policyRepoUrl: refused" =
                lib.any (m: lib.hasInfix "policySigners needs policyRepoUrl" m)
                  (failed (eval { policyPath = path; policySigners = [ signer ]; }));
              "policySigners with a newline: refused" =
                failed (eval { policyPath = path; policyRepoUrl = url; policySigners = [ "a\nb" ]; }) != [ ];
              "policySigners blank entry: refused" =
                failed (eval { policyPath = path; policyRepoUrl = url; policySigners = [ "  " ]; }) != [ ];
              "policySigners comments only: refused" =
                failed (eval { policyPath = path; policyRepoUrl = url; policySigners = [ "# TODO add key" ]; }) != [ ];
              "policySigners: no assertion fails" = failed signed == [ ];
              "policySigners: allowed_signers rendered, one line each" =
                signed.environment.etc."hlctrl/allowed_signers".text == "${signer}\n${signer}\n";
              "policySigners: allowed_signers root 0644" =
                signed.environment.etc."hlctrl/allowed_signers".mode == "0644"
                && signed.environment.etc."hlctrl/allowed_signers".user == "root";
              "policySigners: openssh installed" = lib.any (p: lib.getName p == "openssh") signed.environment.systemPackages;
              "no policySigners: no allowed_signers" = !(bootstrapped.environment.etc ? "hlctrl/allowed_signers");
              "no bootstrap: no HLCTRL_CONFIG_" = !(lib.hasInfix "HLCTRL_CONFIG_"
                atPath.systemd.units."hlctrl-priv@.service".text);
              "policy: no assertion fails" = failed inline == [ ];
              "policy: /etc/hlctrl/policy.yaml installed" = inline.environment.etc ? "hlctrl/policy.yaml";
              "policy: no HLCTRL_POLICY_PATH" = !(hasEnv inline);
              "policyPath: no assertion fails" = failed atPath == [ ];
              "policyPath: no /etc/hlctrl/policy.yaml" = !(atPath.environment.etc ? "hlctrl/policy.yaml");
              "policyPath: HLCTRL_POLICY_PATH set" = lib.hasInfix "Environment=HLCTRL_POLICY_PATH=${path}\n"
                atPath.systemd.units."hlctrl-priv@.service".text;
              "both set: refused" = failed (eval { policy = { version = 1; }; policyPath = path; }) != [ ];
              "neither set: refused" = failed (eval { }) != [ ];
              "relative policyPath: refused" = failed (eval { policyPath = "policy.yaml"; }) != [ ];
            };
            bad = lib.attrNames (lib.filterAttrs (_: ok: !ok) results);
          in
          if bad == [ ] then pkgs.runCommand "hlctrl-module-policy-modes" { } "touch $out"
          else throw "module-policy-modes failed: ${lib.concatStringsSep "; " bad}";
      };
    };
}
