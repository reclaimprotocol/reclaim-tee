# Throwaway image-build environment for the two-tier SEV-SNP image (base UKI +
# app partition). Uses ukify + systemd-repart (two-tier UKI, no full-OS rootfs). Run
# privileged with /dev mounted for the loop-free systemd-repart disk assembly.
# Base images and the Ubuntu archive snapshot are pinned so a rebuild cannot
# drift when live APT repositories supersede a package. Defaults match pins.env.
ARG CA_IMAGE=alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
ARG UBUNTU_DIGEST=sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2

# Ubuntu's minimal image has no TLS roots, but the official snapshot service
# uses HTTPS. The pinned Alpine image still ships an older CA bundle. Bootstrap
# APT with a version-pinned package from Alpine, checked against its SHA256.
# Verify its Alpine signature offline before extracting it. The signing keys
# come from the digest-pinned CA_IMAGE.
# Ubuntu's ca-certificates package replaces this bootstrap bundle below.
FROM ${CA_IMAGE} AS apt-tls
ADD --checksum=sha256:bb008f6d214b6af7576324659856fb63dc8dcb4373f8345ff706388696f1254d \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/ca-certificates-bundle-20261020-r0.apk /ca-certificates-bundle.apk
RUN apk --no-network --keys-dir /etc/apk/keys verify /ca-certificates-bundle.apk \
    && mkdir -p /tmp/ca-root \
    && apk --no-network extract --destination /tmp/ca-root /ca-certificates-bundle.apk

FROM ubuntu:24.04@${UBUNTU_DIGEST}
COPY --from=apt-tls /tmp/ca-root/etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

ENV DEBIAN_FRONTEND=noninteractive

ARG APT_SNAPSHOT=20261202T000000Z

# Cloud-specific kernel: linux-image-gcp or linux-image-aws. Each ships a few
# non-builtin modules the loader bundles+inserts (gve on GCP, sev-guest on AWS).
ARG KERNEL_PKG=linux-image-gcp

# Every tool whose output lands in the measured base UKI is version-pinned
# (snp-image/pins.env -> these build-args): the stub + ukify build it, zstd/cpio
# compress+archive the initrd, binutils backs ukify's PE assembly, systemd ships
# systemd-measure. dosfstools/mtools/python3 only touch the unmeasured disk.
ARG SYSTEMD_BOOT_VER=255.4-1ubuntu8.19
ARG SYSTEMD_UKIFY_VER=255.4-1ubuntu8.19
ARG SYSTEMD_VER=255.4-1ubuntu8.19
ARG ZSTD_VER=1.5.5+dfsg2-2build1.1
ARG CPIO_VER=2.15+dfsg-1ubuntu2.1
ARG BINUTILS_VER=2.42-4ubuntu2.11
ARG SBSIGNTOOL_VER=0.9.4-3.1ubuntu7
ARG EFITOOLS_VER=1.9.2-3ubuntu3
RUN sed -i \
        -e "s#http://archive.ubuntu.com/ubuntu/#https://snapshot.ubuntu.com/ubuntu/${APT_SNAPSHOT}/#" \
        -e "s#http://security.ubuntu.com/ubuntu/#https://snapshot.ubuntu.com/ubuntu/${APT_SNAPSHOT}/#" \
        /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        "systemd=${SYSTEMD_VER}" \
        "systemd-boot-efi=${SYSTEMD_BOOT_VER}" "systemd-ukify=${SYSTEMD_UKIFY_VER}" \
        dosfstools mtools \
        "zstd=${ZSTD_VER}" "cpio=${CPIO_VER}" "binutils=${BINUTILS_VER}" \
        "sbsigntool=${SBSIGNTOOL_VER}" "efitools=${EFITOOLS_VER}" \
        "${KERNEL_PKG}" ca-certificates \
        python3 \
    && rm -rf /var/lib/apt/lists/*
