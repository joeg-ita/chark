---
title: "Tutorial: SBOM and vulnerability gate in the CI pipeline"
description: "Scan every build, keep the SBOM with the artifact and stop the release when a serious vulnerability appears. Step by step, with an API key for the pipeline."
---

# 1. Scan in the pipeline

At the end of this tutorial every build of `shop` is scanned, its SBOM is kept with the artifact, and a serious vulnerability stops the release.

!!! abstract "What you need"
    A server that the runners can reach, over https · an account that is `project-admin` of the project, or `system-admin`

## 1. A key for the pipeline

An API key belongs to one project and can never administer it. Its value is shown only now:

```console
$ chark -p shop key create ci --role scanner
key ce36bdc793c0b10b (ci, scanner), valid until 2027-03-27 17:23:50. It is not shown again:
chark_ce36bdc793c0b10b_…
```

Keep it in the secrets of the CI. The client reads it from `CHARK_API_KEY`; no option accepts it, because the list of processes would show it.

## 2. Scan and keep the reports

```sh
export CHARK_SERVER=https://chark.example.com
export CHARK_API_KEY=...            # from the secrets of the CI

chark scan build/shop.war --target shop -o reports \
  -f table -f cyclonedx-json=bom.json -f sarif=chark.sarif -f html=report.html
```

`--target` says which application of the project this is. Without it the name comes from the file, so `shop-1.4.0.war` and `shop-1.5.0.war` would be two applications.

## 3. Stop the release

| Exit code | Meaning |
|:-:|---|
| `0` | Success. |
| `1` | The scan worked, and `--fail-on` or a policy says no. |
| `2` | Error: the scan did not finish, or something could not be checked. |

```console
$ chark scan build/shop.war --target shop --fail-on critical
…
chark: --fail-on critical: 4 vulnerabilities with severity critical or higher
$ echo $?
1
```

The reports are written before the gate decides, so they are there also when the build fails. A server without data for the ecosystem of the artifact, or components without an exact version, give `2`: "not checked" never looks like "no vulnerabilities". Scan the built artifact or commit the lock file; `--allow-unchecked` [accepts it](../guida/vulnerabilita.md#unchecked).

## 4. Only what is new

An application that already has old vulnerabilities would never pass. Compare it with the last release and stop only what the change brings:

```sh
chark scan build/shop.war --target shop -f table
NEW=$(chark scans list --target shop --limit 1 --json | jq -r '.[0].id')
chark diff "$LAST_RELEASE" "$NEW" --fail-on high
```

`LAST_RELEASE` is the ID of the scan of the version in production, kept by the pipeline at the release. [Comparing scans](../guida/confronto.md) explains the output.

## Next steps

- Ready-made files: [GitHub Actions](../integrazioni/github-actions.md) and [GitLab CI](../integrazioni/gitlab-ci.md).
- Next: [Triage of the vulnerabilities](triage.md).
