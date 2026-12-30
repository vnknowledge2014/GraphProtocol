//! Comprehensive tests for all 10 functional-programming (`lang-fp`) languages and the
//! 6 expanded `lang-extended` languages (`Dart`, `Zig`, `Lua`, `HCL`, `Dockerfile`, `Solidity`)
//! (`KGR-001`, `KGR-013`).

use std::path::Path;

use gap_ngc_code::{Language, extract};

// spec: KGR-001, KGR-013
#[test]
fn fp_ten_languages_extract_or_report_feature_disabled() {
    let cases: &[(&str, Language, &str, &str)] = &[
        (
            "Main.hs",
            Language::Haskell,
            "module Demo where\nimport Data.List\ndata Color = Red | Blue\nnewtype UserId = UserId Int\nclass Showable a where\n  display :: a -> String\ngreet name = name\n",
            "greet",
        ),
        (
            "core.ml",
            Language::OCaml,
            "open Stdlib\ntype user = { name : string }\nlet greet name = name\n",
            "greet",
        ),
        (
            "core.mli",
            Language::OCaml,
            "type user\nval greet : string -> string\n",
            "greet",
        ),
        (
            "Program.fs",
            Language::FSharp,
            "module Demo\nopen System\ntype Color = Red | Blue\nlet greet name = name\n",
            "greet",
        ),
        (
            "Main.elm",
            Language::Elm,
            "module Main exposing (greet)\nimport Html exposing (text)\ntype Msg = Click\ntype alias Model = { count : Int }\ngreet name = name\n",
            "greet",
        ),
        (
            "greeter.ex",
            Language::Elixir,
            "defmodule Demo.Greeter do\n  alias Demo.Helper\n  def greet(name) do\n    Helper.format(name)\n  end\nend\n",
            "greet",
        ),
        (
            "greeter.erl",
            Language::Erlang,
            "-module(greeter).\n-export([greet/1]).\n-record(user, {name}).\ngreet(Name) -> Name.\n",
            "greet",
        ),
        (
            "greeter.gleam",
            Language::Gleam,
            "import gleam/io\npub type Role { Admin User }\npub fn greet(name: String) -> String { io.println(name) name }\n",
            "greet",
        ),
        (
            "Greeter.scala",
            Language::Scala,
            "import scala.util.Try\ntrait Showable\nenum Color { case Red, Blue }\nobject Greeter { def greet(name: String): String = name }\n",
            "Greeter",
        ),
        (
            "core.clj",
            Language::Clojure,
            "(ns demo.core (:require [clojure.string :as str]))\n(defprotocol Showable (display [this]))\n(defrecord User [name])\n(defn greet [name] (str/upper-case name))\n(deftest greet-test (greet \"ada\"))\n",
            "greet",
        ),
        (
            "flake.nix",
            Language::Nix,
            "{ pkgs, ... }: { imports = [ ./hardware.nix ]; greet = name: \"hi ${name}\"; enabled = true; }\n",
            "greet",
        ),
    ];

    assert_eq!(Language::from_slug("hs"), Some(Language::Haskell));
    assert_eq!(Language::from_slug("ml"), Some(Language::OCaml));
    assert_eq!(Language::from_slug("f#"), Some(Language::FSharp));
    assert_eq!(Language::from_slug("clj"), Some(Language::Clojure));
    assert_eq!(Language::from_slug("ex"), Some(Language::Elixir));
    assert_eq!(Language::from_slug("erl"), Some(Language::Erlang));

    for (path, lang, src, expected) in cases {
        assert_eq!(Language::from_path(Path::new(path)), Some(*lang), "{path}");
        assert!(lang.is_fp_tier(), "{path} should be fp tier");

        #[cfg(feature = "lang-fp")]
        {
            let g = extract::extract_file(path, *lang, src.as_bytes())
                .unwrap_or_else(|e| panic!("{path} failed: {e}"));
            assert!(
                g.nodes.iter().any(|n| n.label == *expected),
                "{path} missing `{expected}`, got {:?}",
                g.nodes.iter().map(|n| &n.label).collect::<Vec<_>>()
            );
            for n in &g.nodes {
                assert_eq!(n.signature_hash.len(), 64);
                assert_eq!(n.body_hash.len(), 64);
            }
        }
        #[cfg(not(feature = "lang-fp"))]
        {
            let _ = expected;
            let err = extract::extract_file(path, *lang, src.as_bytes())
                .expect_err("disabled lang-fp must fail cleanly");
            assert!(err.contains("lang-fp"), "{path}: unexpected err `{err}`");
        }
    }
}

// spec: KGR-001, KGR-013
#[test]
fn extra_six_extended_languages_extract_or_report_feature_disabled() {
    let cases: &[(&str, Language, &str, &str)] = &[
        (
            "app.dart",
            Language::Dart,
            "import 'dart:core';\nclass Greeter { String greet(String name) => name; }\nenum Role { admin, user }\n",
            "Greeter",
        ),
        (
            "main.zig",
            Language::Zig,
            "const std = @import(\"std\");\npub const Point = struct { x: i32, y: i32 };\npub fn add(a: i32, b: i32) i32 { return a + b; }\n",
            "add",
        ),
        (
            "script.lua",
            Language::Lua,
            "local json = require(\"json\")\nfunction greet(name)\n  return name\nend\n",
            "greet",
        ),
        (
            "main.tf",
            Language::Hcl,
            "resource \"aws_s3_bucket\" \"assets\" {\n  bucket = \"gap\"\n}\nmodule \"net\" {\n  source = \"./net\"\n}\n",
            "resource.aws_s3_bucket.assets",
        ),
        (
            "Dockerfile",
            Language::Dockerfile,
            "FROM rust:1.98 AS builder\nARG PROFILE=release\nENV APP_ENV=prod\n",
            "builder",
        ),
        (
            "Containerfile.prod",
            Language::Dockerfile,
            "FROM gcr.io/distroless/cc-debian12 AS runtime\n",
            "runtime",
        ),
        (
            "Vault.sol",
            Language::Solidity,
            "pragma solidity ^0.8.24;\nimport \"./Ownable.sol\";\ncontract Vault {\n  function deposit() public {}\n}\n",
            "Vault",
        ),
    ];

    assert_eq!(Language::from_slug("terraform"), Some(Language::Hcl));
    assert_eq!(
        Language::from_slug("containerfile"),
        Some(Language::Dockerfile)
    );
    assert_eq!(Language::from_slug("sol"), Some(Language::Solidity));

    for (path, lang, src, expected) in cases {
        assert_eq!(Language::from_path(Path::new(path)), Some(*lang), "{path}");
        assert!(lang.is_extended_tier(), "{path} should be extended tier");

        #[cfg(feature = "lang-extended")]
        {
            let g = extract::extract_file(path, *lang, src.as_bytes())
                .unwrap_or_else(|e| panic!("{path} failed: {e}"));
            assert!(
                g.nodes.iter().any(|n| n.label == *expected),
                "{path} missing `{expected}`, got {:?}",
                g.nodes.iter().map(|n| &n.label).collect::<Vec<_>>()
            );
            for n in &g.nodes {
                assert_eq!(n.signature_hash.len(), 64);
                assert_eq!(n.body_hash.len(), 64);
            }
        }
        #[cfg(not(feature = "lang-extended"))]
        {
            let _ = expected;
            let err = extract::extract_file(path, *lang, src.as_bytes())
                .expect_err("disabled lang-extended must fail cleanly");
            assert!(
                err.contains("lang-extended"),
                "{path}: unexpected err `{err}`"
            );
        }
    }
}
