{
  inputs = {
    nixpkgs.url = "nixpkgs";
    flake-utils.url = "github:numtide/flake-utils";
  };
  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem
      (system:
        let
          pkgs = nixpkgs.legacyPackages."${system}";
          l = pkgs.lib // builtins;
        in
        {
          apps.default = {
            type = "app";
            program = "${self.packages."${system}".trex-run}/bin/trex-run";
          };
          packages.trex-run = pkgs.stdenv.mkDerivation {
            name = "tex-run";
            buildInputs = [
              (pkgs.python3.withPackages (ps: [
                # External libraries
                ps.rich
                ps.humanize
                ps.matplotlib
                # Development
                ps.python-lsp-server
                ps.ipython
                ps.flake8
                # TRex Python bindings
                self.packages."${system}".trex-python
              ]))
            ];
            unpackPhase = "true";
            installPhase = ''
              install -Dm755 ${./trex-run} $out/bin/trex-run
            '';
          };
          packages.trex-python = pkgs.python3Packages.buildPythonPackage (
            let
              version = "3.00";
              src = pkgs.fetchFromGitHub {
                owner = "cisco-system-traffic-generator";
                repo = "trex-core";
                rev = "v${version}";
                sha256 = "sha256-o+s+wx3tacCrWYDTUU1bYGBOxUbN0zb4ETPlrBGSI4U=";
              };
              # This is ugly!
              external_libs = pkgs.stdenvNoCC.mkDerivation {
                inherit version src;
                pname = "trex-external-libs";
                nativeBuildInputs = [
                  pkgs.autoPatchelfHook
                  pkgs.stdenv.cc.cc.lib
                ];
                installPhase = ''
                  cp -a scripts/external_libs $out
                '';
              };
            in
            {
              inherit version src;
              pname = "trex-python";
              sourceRoot = "source/scripts/automation/trex_control_plane/interactive";
              format = "other";
              buildPhase = ''
                sed -i "/^def __load/i os.environ['TREX_EXT_LIBS'] = '${external_libs}'" trex/__init__.py
              '';
              installPhase = ''
                mkdir -p $out/lib/python3.10/site-packages
                cp -a trex $out/lib/python3.10/site-packages/.
              '';
            }
          );
          devShells.default = pkgs.mkShell {
            name = "trex-run-dev";
            buildInputs = self.packages."${system}".trex-run.buildInputs ++ [
              self.packages."${system}".trex-run
            ];
          };
        });
}
