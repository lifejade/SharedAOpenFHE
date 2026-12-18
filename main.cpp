// Port of main.go:  ./sharedA_main [logN=16] [maxSize=64] [trynum=10] [dropLevels=0]
#include "shared_a.h"

#include <chrono>
#include <complex>
#include <iostream>
#include <random>

using namespace lbcrypto;
using namespace sharedA;
using cplx  = std::complex<double>;
using Clock = std::chrono::steady_clock;

static double Secs(Clock::time_point t0) {
    return std::chrono::duration<double>(Clock::now() - t0).count();
}

static std::vector<std::vector<cplx>> RandomInputs(uint32_t n, uint32_t slots, std::mt19937_64& rng) {
    std::uniform_real_distribution<double> U(-1.0, 1.0);
    std::vector<std::vector<cplx>> v(n, std::vector<cplx>(slots));
    for (auto& row : v)
        for (auto& x : row)
            x = cplx(U(rng), U(rng));
    return v;
}

static double MaxErr(CryptoContext<DCRTPoly> cc, const PrivateKey<DCRTPoly>& sk, ConstCiphertext<DCRTPoly> ct,
                     const std::vector<cplx>& want) {
    Plaintext pt;
    cc->Decrypt(sk, ct, &pt);
    pt->SetLength(want.size());
    const auto got = pt->GetCKKSPackedValue();
    double e       = 0;
    for (size_t i = 0; i < want.size(); ++i)
        e = std::max(e, std::abs(got[i] - want[i]));
    return e;
}

static void Check(const char* name, CryptoContext<DCRTPoly> cc, const KeyPair<DCRTPoly>& kp,
                  const SharedASwitcher& sw, uint32_t dropLevels, std::mt19937_64& rng) {
    const uint32_t n     = sw.Size();
    const uint32_t slots = cc->GetRingDimension() / 2;
    auto values          = RandomInputs(n, slots, rng);
    std::vector<Ciphertext<DCRTPoly>> cts(n);
    for (uint32_t j = 0; j < n; ++j) {
        cts[j] = cc->Encrypt(kp.publicKey, cc->MakeCKKSPackedPlaintext(values[j]));
        if (dropLevels > 0)
            cc->LevelReduceInPlace(cts[j], nullptr, dropLevels);  // dropLevels만큼 레벨 낮춤, 테스트용임, 레벨 커도 무방
    }

    // 다수의 암호문 -> sharedA form
    auto t0 = Clock::now();
    auto sh_cts = sw.ToSharedA(cts);
    std::cout << name << " ToSharedA time: " << Secs(t0) << " s\n";

    // sharedA form -> 다수의 암호문 (원래 비밀키)
    t0        = Clock::now();
    auto back = sw.FromSharedA(sh_cts);
    std::cout << name << " FromSharedA time: " << Secs(t0) << " s\n";

    double plainErr = 0, sharedErr = 0, backErr = 0;
    for (uint32_t j = 0; j < n; ++j) {
        plainErr  = std::max(plainErr, MaxErr(cc, kp.secretKey, cts[j], values[j]));
        sharedErr = std::max(sharedErr, MaxErr(cc, sw.SecretKey(j), sh_cts.Extract(j), values[j]));
        backErr   = std::max(backErr, MaxErr(cc, kp.secretKey, back[j], values[j]));
    }
    std::cout << "plain err : " << plainErr << "\nsharedA err : " << sharedErr << "\nbackward err : " << backErr
              << "\n\n";
}

int main(int argc, char** argv) {
    const uint32_t logN    = argc > 1 ? std::stoul(argv[1]) : 16;
    const uint32_t maxSize = argc > 2 ? std::stoul(argv[2]) : 64;
    const uint32_t trynum  = argc > 3 ? std::stoul(argv[3]) : 10;
    const uint32_t drop    = argc > 4 ? std::stoul(argv[4]) : 0;

    // Lattigo literal: LogN 16, LogQ {48, 40 x 9}, LogP {52 x 3}, scale 2^40
    //   -> 10 q-primes, dnum = ceil(10/3) = 4
    CCParams<CryptoContextCKKSRNS> p;
    p.SetRingDim(1u << logN);
    p.SetBatchSize(1u << (logN - 1));
    p.SetMultiplicativeDepth(9);
    p.SetFirstModSize(48);
    p.SetScalingModSize(40);
    p.SetScalingTechnique(FIXEDMANUAL);
    p.SetKeySwitchTechnique(HYBRID);
    p.SetNumLargeDigits(4);
    p.SetCKKSDataType(COMPLEX);        // Lattigo test uses complex slots; OpenFHE defaults to REAL
    p.SetSecurityLevel(HEStd_NotSet);  // allow small logN for testing; logN=16 is >128-bit for this QP

    auto cc = GenCryptoContext(p);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto cp = std::dynamic_pointer_cast<CryptoParametersRNS>(cc->GetCryptoParameters());
    std::cout << "N=2^" << logN << "  maxSize=" << maxSize << "  |Q|=" << cp->GetElementParams()->GetParams().size()
              << "  |P|=" << cp->GetParamsP()->GetParams().size() << "  dnum=" << cp->GetNumPartQ()
              << "  logQP=" << cp->GetParamsQP()->GetModulus().GetMSB() << "\n\n";

    auto kp = cc->KeyGen();

    //SharedA = Multi-Secret임. 변환기 생성 시 전용 비밀키 maxSize개 + 변환/역변환 키를 모두 생성
    //NaiveSharedASwitcher는 O(n^2) 키, RecursiveSharedASwitcher는 O(n) 키를 생성
    //시간 복잡도는 Recursive가 더 낫긴 한데, n(암호문 개수)이 작으면 Naive가 더 빠를 수도 있음, 한번 비교해가면서 실행해보셈
    auto t0 = Clock::now();
    //NaiveSharedA 방식임 여기 인스턴스에서 전용 secret생성, 변환키 생성, 역변환키 생성 및 암호문 변환까지 모두 수행함
    NaiveSharedASwitcher naive(cc, kp.secretKey, maxSize);
    std::cout << "Naive key generation time: " << Secs(t0) << " s\n";

    t0 = Clock::now();
    //RecursiveSharedA 방식임 여기 인스턴스에서 전용 secret생성, 변환키 생성, 역변환키 생성 및 암호문 변환까지 모두 수행함
    RecursiveSharedASwitcher recursive(cc, kp.secretKey, maxSize);
    std::cout << "Recursive key generation time: " << Secs(t0) << " s\n\n";

    std::mt19937_64 rng(std::random_device{}());
    for (uint32_t t = 0; t < trynum; ++t) {
        std::cout << "try number : " << t << "\n";
        Check("Naive", cc, kp, naive, drop, rng);
        Check("Recursive", cc, kp, recursive, drop, rng);
        std::cout << "//////////////////////////////////////\n\n";
    }
    return 0;
}
