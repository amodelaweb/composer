{
  description = "Composer dev shell";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  outputs = { nixpkgs, ... }:
    let
      systems = [ "aarch64-darwin" "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (s: f nixpkgs.legacyPackages.${s});
    in {
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          # Toolchain comes from the system profile; the shell adds the libraries rustc links against.
          # nodejs_24: @todoist/mcp requires node >= 24.
          packages = [ pkgs.libiconv pkgs.nodejs_24 ];
        };
      });
    };
}
