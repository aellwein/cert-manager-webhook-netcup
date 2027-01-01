# The image of the webhook. It holds binaries that were built before, so there is nothing to compile
# or to emulate here. The build context has one directory for each platform with its binary, named
# `webhook`: amd64, arm64, armv7, ppc64le, riscv64 and s390x.
#
# Each platform has a base image of its own, pinned by digest so updates are proposed by Renovate. The
# binaries of riscv64 and s390x need glibc. The others are static, so their image has no libraries at all.
ARG TARGETARCH
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS amd64
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS arm64
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS arm
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS ppc64le
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS riscv64
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS s390x

FROM ${TARGETARCH}
ARG TARGETARCH TARGETVARIANT
COPY --chmod=0755 ${TARGETARCH}${TARGETVARIANT}/webhook /usr/local/bin/webhook
# Numeric, so Kubernetes can check runAsNonRoot. 65532 is the nonroot user of distroless.
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/webhook"]
