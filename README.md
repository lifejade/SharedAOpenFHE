# SharedA (OpenFHE port)

[SharedALattigo](https://github.com/lifejade/SharedALattigo)의 OpenFHE(C++) 포팅.
Bae–Cheon–Hanrot–Park–Stehlé, *Plaintext-Ciphertext Matrix Multiplication and FHE Bootstrapping: Fast and Fused* 의
shared-a 포맷 변환 (Sec. 3.2 naive, Sec. 3.3 recursive FmtSwitch, Sec. 3.4 backward).

## 사용법

```cpp
#include "shared_a.h"
using namespace sharedA;

// 생성 시 전용 비밀키 sk'_0..sk'_{n-1}, 정방향 fmt 키, 역방향 키(sk'_i -> sk)를 모두 생성
RecursiveSharedASwitcher sw(cc, kp.secretKey, n);   // 또는 NaiveSharedASwitcher

SharedACiphertext sh = sw.ToSharedA(cts);    // sk 아래 암호문 n개 (같은 레벨) -> shared-a
// sh.a, sh.b[i] : a * sw.SecretKey(i) + b[i] ~ m_i
std::vector<Ciphertext<DCRTPoly>> back = sw.FromSharedA(sh);   // shared-a -> sk 아래 암호문 n개
```

| 클래스 | 정방향 키 크기 | 비고 |
|---|---|---|
| `NaiveSharedASwitcher` (Sec. 3.2) | O(n²) gadget 원소 (N=2^16, n=64: ~100 GiB) | gadget product 한 번 |
| `RecursiveSharedASwitcher` (Sec. 3.3) | O(n) (같은 조건 ~7 GiB) | log₂n 레이어, 보통 이쪽이 더 빠름 |

## 파일 구성

| 파일 | 내용 | Lattigo (Go) |
|---|---|---|
| `include/shared_a.h` | `SharedACiphertext`, `FmtGadgetKey`, `SharedASwitcher`(추상) + 두 구현 | `src/ksw/SharedAStructs.go` |
| `src/switcher.cpp` | 공통: 비밀키/역방향 키 생성, `GenFmtKey`, `GadgetProductLazy`, `FromSharedA` | `keygenerator.go`, `keyswitching.go` |
| `src/naive_switcher.cpp` | naive 키 생성 + `ToSharedA` | `GenEvaluationKey`, `FmtSwitch` |
| `src/recursive_switcher.cpp` | 레이어별 키 생성 + `ToSharedA` | `ImprovedGenEvaluationKey`, `ImproveFmtSwitch` |
| `main.cpp` | 정확도/시간 테스트 | `main.go` |

## 구현 방식

- **키 생성** (`GenFmtKey`): `KeySwitchHYBRID::KeySwitchGenInternal(sOld, sNew, ekPrev)` 사용.
  `ekPrev`를 주면 그 a-vector를 재사용하므로 입력 k의 `A[k]`를 모든 출력이 공유.
  `P·g·sk`가 들어가지 않는 항목은 sOld = 0 키로 생성 → 0의 암호화.
  (Lattigo의 `encryptZeroSk` + `AddPolyTimesGadgetVectorToGadgetCiphertext`에 해당)
- **가젯 곱** (`GadgetProductLazy`): 입력마다 `EvalKeySwitchPrecomputeCore`(ModUp, = Lattigo `DecomposeSingleNTT`)를 한 번 하고,
  Q_l·P 기저에서 A와 모든 B 행에 누적 (ModDown은 호출자가).
  입력이 최상위 레벨이 아니면 OpenFHE `EvalFastKeySwitchCoreExt`와 같은 방식으로 키의 떨어진 q-tower를 건너뜀.
- **Recursive**: Lattigo와 같은 레이어 순서·인덱싱 (pair (2b,2b+1) → slot b), 중간 비밀키 sk^{(l)} = sk'_0..sk'_{2^l−1}.
  b-part 보정값은 모든 레이어에 걸쳐 Q_l·P 기저에 누적하고 마지막에 출력마다 ModDown 한 번.
  a-part만 다음 레이어의 digit 분해를 위해 레이어마다 ModDown → ModDown 횟수 n·log n + n−1 → 2n−1.
  (N=2^14 기준 ToSharedA 시간: n=32 0.57→0.43 s, n=64 1.28→0.95 s, 오차 수준 동일)
- **Backward** (`FromSharedA`): 일반 HYBRID 키 sk'_i → sk로 key switching. 공유 a를 한 번만 ModUp한 뒤
  출력마다 `EvalFastKeySwitchCore`(MultSwk + ModDown) → ModUp n번 → 1번 (논문 Table 2).
  정방향/역방향 키를 함께 쓰므로 circular security 가정이 필요 (논문 Sec. 3.4).

## Lattigo 대비 차이

- 전용 비밀키 sk'_i: Lattigo는 Xe(가우시안)에서 샘플링, 여기서는 `cc->KeyGen()`(기본 균등 ternary).
- P 소수 크기: Lattigo는 52비트×3 지정, OpenFHE는 자동 선택 (dnum=4는 `SetNumLargeDigits(4)`로 맞춤).
- 테스트에서 `SetCKKSDataType(COMPLEX)` 필요 (OpenFHE ≥1.3 기본값 REAL은 허수부를 버림).
- `SetSecurityLevel(HEStd_NotSet)`: 작은 N 테스트용. 실사용 시 보안 수준 지정.

## 빌드

요구 사항: C++17 컴파일러, CMake ≥ 3.16, [OpenFHE](https://github.com/openfheorg/openfhe-development)
(테스트 버전 v1.6.1, OpenMP 권장).

### 1. OpenFHE 설치 (이미 설치돼 있으면 생략)

```bash
git clone --depth 1 --branch v1.6.1 https://github.com/openfheorg/openfhe-development.git
cmake -S openfhe-development -B openfhe-development/build -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_INSTALL_PREFIX=/usr/local -DWITH_OPENMP=ON \
      -DBUILD_UNITTESTS=OFF -DBUILD_BENCHMARKS=OFF -DBUILD_EXAMPLES=OFF
cmake --build openfhe-development/build -j
sudo cmake --install openfhe-development/build && sudo ldconfig
```

### 2. SharedA 빌드

```bash
git clone <this repo> && cd SharedAOpenFHE
cmake -B build -DCMAKE_BUILD_TYPE=Release
#   OpenFHE를 다른 경로에 설치했다면: -DOpenFHE_DIR=<install>/lib/OpenFHE
cmake --build build -j
```

결과물: `build/libsharedA.a` (라이브러리), `build/sharedA_main` (테스트 실행 파일).
`build/` 는 `.gitignore` 에 포함돼 있음.

### 3. 실행

```bash
./build/sharedA_main [logN=16] [maxSize=64] [trynum=10] [dropLevels=0]
./build/sharedA_main 12 8 1        # 빠른 확인 (수 초)
./build/sharedA_main 14 32 1 8     # 입력을 8레벨 낮춰서 테스트
OMP_NUM_THREADS=32 ./build/sharedA_main 16 64 1
```

- `maxSize`: 한 번에 변환하는 암호문 수 n (2의 거듭제곱, ≥ 2)
- 테스트는 Naive와 Recursive 변환기를 모두 만들기 때문에, naive 키가 O(n²) 메모리를 씀
  (logN=16, n=64면 ~100 GiB). 큰 설정은 메모리를 확인하고 실행.

### 다른 프로젝트에서 사용

`include/shared_a.h` 와 `src/*.cpp` 를 가져가거나 `libsharedA.a` 를 링크
(OpenFHE 링크/인클루드 설정은 `CMakeLists.txt` 참고).

### Docker

OpenFHE까지 포함한 개발 컨테이너 (소스 복사 + 미리 빌드, 진입 시 bash):

```bash
docker build -t shareda .                                  # SharedAOpenFHE 폴더에서
docker build --build-arg OPENFHE_NATIVEOPT=ON -t shareda . # -march=native (빌드한 서버 계열 CPU 전용)
docker build --build-arg OPENFHE_VERSION=v1.6.1 -t shareda .

docker run -it --init --name shareda-work shareda          # 처음 실행 (작업 내용 유지)
docker start -ai shareda-work                              # 다시 들어가기

# 컨테이너 안 (/work/SharedAOpenFHE, 이미 빌드됨)
cmake --build build -j && ./build/sharedA_main 12 8 1
```

## 검증 결과 (2코어, 1회)

| 설정 | Naive err | Recursive err | plain err |
|---|---|---|---|
| N=2^12, n=8 | 3.7e-7 | 6.7e-7 | ~6e-8 |
| N=2^13, n=16 | 1.1e-6 | 3.0e-6 | ~1.4e-7 |
| N=2^12, n=8, 8레벨 drop | 3.8e-7 | 7.9e-7 | ~7e-8 |

Lattigo `check.txt` (N=2^16, n=64): sharedA err 4–5e-7 / 8–10e-7 와 같은 수준.
