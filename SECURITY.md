# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it
privately through GitHub: **Security > Report a vulnerability** in this
repository. You will get an answer within a few days.

Include what is affected (okdctl, a workflow, a playbook, a default),
how to reproduce it and the impact you see.

## Supported versions

Only the latest release and `main` receive fixes.

## Scope

In scope: `okdctl`, the OpenTofu and Ansible code, the workflows and the
defaults they set (firewall, certificates, access). Out of scope: Proxmox
VE, OKD, Longhorn, KubeVirt, Authentik and cert-manager themselves -
report those upstream.
