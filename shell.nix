# Pinned to the same nixpkgs revision and Clang major as the Devs integration.
{ pkgs ? import (builtins.fetchTree {
    type = "github";
    owner = "NixOS";
    repo = "nixpkgs";
    rev = "da6dc0e7b26060f2f71ce3ef7088fb56ee44fa36";
    narHash = "sha256-MlvRfa1O5Cqc2/a+gG+l9TSuowEoCKCmrJ1d9oAVm0I=";
  }) { }
}:
(pkgs.mkShell.override { stdenv = pkgs.llvmPackages_21.stdenv; }) {
  nativeBuildInputs = [ pkgs.cmake pkgs.ninja ];
  buildInputs = [ pkgs.openssl ];
}
