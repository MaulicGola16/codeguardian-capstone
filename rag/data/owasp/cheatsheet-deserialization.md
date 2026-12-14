---
title: Deserialization Cheat Sheet (summary)
source: OWASP Cheat Sheet Series - Deserialization
url: https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html
doc_type: owasp
topic: insecure-deserialization
language: any
owasp_id: A08:2021
cwe_id: CWE-502
---

# Insecure Deserialization

## Why deserialising untrusted data is dangerous

Serialisation formats that can describe arbitrary objects can also describe objects whose
construction runs code. When an application deserialises data that an attacker controls
(a cookie, a request body, a file upload, a message from a queue), the attacker can
trigger remote code execution, change application state or cause denial of service. The
attack happens during deserialisation itself, before any validation of the result.

## Python: pickle, marshal, shelve and unsafe YAML

Python's `pickle.loads` and `pickle.load` will execute code chosen by whoever produced the
bytes (through `__reduce__`), so they must never be used on untrusted input; the same
applies to `marshal`, `shelve`, `dill` and `jsonpickle`. PyYAML's `yaml.load` with the
full or unsafe loader can create arbitrary Python objects; use `yaml.safe_load` instead,
which only builds plain types. Old PyYAML versions (before 5.4) also had unsafe default
behaviour, so keep PyYAML updated.

## Safer alternatives

Use a data-only format such as JSON for anything crossing a trust boundary, and validate
the result against a schema (for example with pydantic). If objects must be signed
session data, use a library that signs JSON (for example `itsdangerous`) instead of
pickling. If a binary format is required, use one with a strict schema such as Protocol
Buffers.

## Java, .NET and JavaScript

In Java avoid native serialisation of untrusted data or use look-ahead deserialisation with
an allow-list of classes. In .NET avoid `BinaryFormatter`. In JavaScript avoid libraries
that revive functions from serialised data (for example `node-serialize`) and never pass
untrusted strings to `eval` or `Function`.

## Defence in depth

Sign or encrypt serialised data you produce and verify it before deserialising; run
deserialisation with low privileges; log failures and unexpected types.
