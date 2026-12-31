---
title: "SBOM and vulnerability scan in GitLab CI"
description: "Add chark to a GitLab pipeline: scan the artifact, keep the CycloneDX SBOM and stop the release when a vulnerability or a policy says so."
---

# GitLab CI

!!! abstract "What you need"
    A chark server that the runners can reach over https · an API key of the project, in the masked and protected variable `CHARK_API_KEY` (*Settings → CI/CD → Variables*)

```yaml title=".gitlab-ci.yml"
chark:
  stage: test
  image: golang:1.27
  needs: [package]              # the job that builds the artifact
  variables:
    CHARK_SERVER: https://chark.example.com
  script:
    - go install github.com/joeg-ita/chark/cmd/chark@master     # better: a commit
    - chark scan build/shop.war --target shop -o reports
        -f table -f cyclonedx-json=bom.json -f html=report.html --policy
  artifacts:
    when: always                # also when the gate fails
    paths: [reports]
    reports:
      cyclonedx: reports/bom.json
```

`artifacts:reports:cyclonedx` hands the SBOM to the dependency list of GitLab, in the editions that have it. If your version does not accept CycloneDX 1.7, set [`spec_version`](../guida/report.md) in the server.

To scan the repository without a build, register it once and let the server clone it:

```sh
chark target create api --repo https://gitlab.com/acme/api
chark git-credential set gitlab.com -u oauth2             # for a private one: asks for the token
```

```yaml
  script:
    - chark scan --target api --ref "$CI_COMMIT_SHA" --policy
```

A GitLab in your network has a private address: the administrator of chark must list it in `git.private_hosts`.
