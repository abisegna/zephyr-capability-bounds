FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      git cmake ninja-build gperf ccache dfu-util device-tree-compiler wget \
      python3-dev python3-pip python3-venv python3-setuptools python3-wheel \
      xz-utils file make gcc g++ libsdl2-dev libmagic1 \
      qemu-system-arm qemu-system-misc clang llvm lld ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# west + python deps in a venv
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir west pyelftools
ENV PATH=/opt/venv/bin:/opt/toolchains/zephyr-sdk-1.0.1:$PATH
# Zephyr SDK: minimal framework + arm toolchain only
WORKDIR /opt/toolchains
ARG SDK=https://github.com/zephyrproject-rtos/sdk-ng/releases/download/v1.0.1
RUN wget -q $SDK/zephyr-sdk-1.0.1_linux-aarch64_minimal.tar.xz \
    && tar xf zephyr-sdk-1.0.1_linux-aarch64_minimal.tar.xz && rm *.tar.xz \
    && cd zephyr-sdk-1.0.1 \
    && wget -q $SDK/toolchain_gnu_linux-aarch64_arm-zephyr-eabi.tar.xz \
    && tar xf toolchain_gnu_linux-aarch64_arm-zephyr-eabi.tar.xz && rm *.tar.xz \
    && ./setup.sh -t arm-zephyr-eabi -c
ENV ZEPHYR_SDK_INSTALL_DIR=/opt/toolchains/zephyr-sdk-1.0.1
RUN /opt/venv/bin/pip install --no-cache-dir pyyaml packaging pykwalify canopen natsort anytree intelhex jsonschema jinja2 colorama ply pyserial
WORKDIR /work
CMD ["bash"]
