# Vettalon

Vettalon audits your own source code with open-source scanners and, in deep
mode, an adversarial multi-model review. One model family finds candidates and
a different family tries to refute them before they are retained for human
review.

This npm package installs the prebuilt Vettalon CLI for supported macOS and
Linux platforms. The platform binary is delivered by an optional
`@vettalon/*` package with the same version.

## 30-second quick start

On macOS or Linux (arm64 or x64), open a terminal in a repository you are
authorized to review.

```bash
npm install --global vettalon
vettalon scan . --ast-slice
```

The scan can attach bounded static evidence to command and path findings in
JavaScript, TypeScript, and Python. See the [repository](https://github.com/zhixuli0406/vettalon)
and the [AST slicing guide](https://github.com/zhixuli0406/vettalon/blob/main/docs/AST-SLICING.md).
Compare the open-source CLI and commercial editions on the
[editions page](https://vettalon.dudustudio.monster/#editions).

## Data and trust boundaries

The default scanner pass operates on the local checkout, but optional scanners
can have their own update or network behavior. Deep mode sends the source
fragments needed for review to the model providers you configure. Review the
[data-flow documentation](https://github.com/zhixuli0406/vettalon/blob/main/docs/DATA-FLOW.md)
before using it on sensitive code.

Findings marked `needs_human` are candidates, not confirmed vulnerabilities.
Use the JSON/SARIF evidence and reproduce the issue before disclosure.

To verify npm registry signatures and provenance in a project that installs
Vettalon:

```bash
npm audit signatures
```

Release verification details are in the
[trust guide](https://github.com/zhixuli0406/vettalon/blob/main/docs/TRUST.md).

## License

Apache-2.0. See the [repository license](https://github.com/zhixuli0406/vettalon/blob/main/LICENSE).
