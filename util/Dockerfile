# The image of the webhook. It holds binaries that were built before, so there is nothing to compile
# or to emulate here. The build context has one directory for each platform with its binary, named
# `webhook`: amd64, arm64, armv7, ppc64le, riscv64 and s390x.
#
# The base image is pinned by digest so updates are proposed by Renovate. It has glibc, which the binaries
# of riscv64 and s390x need. The others are static.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
ARG TARGETARCH TARGETVARIANT
COPY --chmod=0755 ${TARGETARCH}${TARGETVARIANT}/webhook /usr/local/bin/webhook
# Numeric, so Kubernetes can check runAsNonRoot. 65532 is the nonroot user of distroless.
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/webhook"]
