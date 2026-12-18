# SharedA (OpenFHE port) — 개발 환경 (소스 + 빌드 결과가 컨테이너 안에 있음)
#
# 빌드 (SharedAOpenFHE 폴더 안에서):
#   docker build -t shareda .
#
# 처음 실행 (이름 붙여서, --rm 없이 -> 작업 내용 유지):
#   docker run -it --init --name shareda-work shareda
#
# 다음부터 같은 컨테이너로 다시 들어가기:
#   docker start -ai shareda-work
#
# 컨테이너 안:
#   cd /work/SharedAOpenFHE            (소스 위치, 이미 빌드돼 있음)
#   vim src/keyswitching.cpp            (수정)
#   cmake --build build -j              (다시 빌드)
#   ./build/sharedA_main 12 8 1         (실행: logN maxSize trynum [dropLevels])

FROM ubuntu:24.04

ARG OPENFHE_VERSION=v1.6.1
# ON = -march=native (더 빠름, 대신 빌드한 서버와 같은 계열 CPU에서만 동작)
ARG OPENFHE_NATIVEOPT=OFF
# 소스 위치 (build context 기준)
ARG SRC_DIR=.

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake git ca-certificates \
        vim nano gdb less \
    && rm -rf /var/lib/apt/lists/*

# ---- OpenFHE ----
RUN git clone --depth 1 --branch ${OPENFHE_VERSION} \
        https://github.com/openfheorg/openfhe-development.git /tmp/openfhe \
    && cmake -S /tmp/openfhe -B /tmp/openfhe/build \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
        -DWITH_OPENMP=ON \
        -DWITH_NATIVEOPT=${OPENFHE_NATIVEOPT} \
        -DBUILD_UNITTESTS=OFF -DBUILD_BENCHMARKS=OFF \
        -DBUILD_EXAMPLES=OFF -DBUILD_EXTRAS=OFF \
    && cmake --build /tmp/openfhe/build -j"$(nproc)" \
    && cmake --install /tmp/openfhe/build \
    && rm -rf /tmp/openfhe \
    && ldconfig

ENV OpenFHE_DIR=/usr/local/lib/OpenFHE

# ---- SharedA 소스 (컨테이너 안에 복사) + 미리 빌드 ----
WORKDIR /work/SharedAOpenFHE
COPY ${SRC_DIR} .
RUN test -f CMakeLists.txt || { echo "ERROR: CMakeLists.txt not found. Run docker build from the SharedAOpenFHE folder, or pass --build-arg SRC_DIR=<path>"; ls -la; exit 1; } \
    && cmake -B build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build -j"$(nproc)"

CMD ["bash"]
