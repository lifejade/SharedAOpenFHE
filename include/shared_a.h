// SharedA (shared a-part multi-secret RLWE) format switching for OpenFHE CKKS.
// Bae-Cheon-Hanrot-Park-Stehle, "Plaintext-Ciphertext Matrix Multiplication and FHE Bootstrapping:
// Fast and Fused", Sec. 3. Port of github.com/lifejade/SharedALattigo (src/ksw/*.go).
//
// Convention (same as Lattigo / OpenFHE):  ct = (c0, c1),  Dec = c0 + c1 * s
//   paper notation (a, b):  a = c1,  b = c0,  a*sk + b ~ m
//
// Usage:
//   RecursiveSharedASwitcher sw(cc, kp.secretKey, n);   // generates sk'_0..sk'_{n-1} and all keys
//   SharedACiphertext sh = sw.ToSharedA(cts);           // n ciphertexts under sk -> shared-a
//   ... shared-a operations ...
//   auto cts2 = sw.FromSharedA(sh);                     // shared-a -> n ciphertexts under sk
//
// Requires: CKKS + HYBRID key switching.
#pragma once

#include "openfhe.h"
#include "keyswitch/keyswitch-hybrid.h"

#include <functional>
#include <vector>

namespace sharedA {

using namespace lbcrypto;

// n ciphertexts sharing their a-part:  a * sk'_i + b_i ~ m_i
// Lattigo: ksw.SharedACiphertext (ValueA -> a, ValueB -> b)
struct SharedACiphertext {
    DCRTPoly a;                 // shared a-part (OpenFHE c1), EVALUATION format, basis Q_l
    std::vector<DCRTPoly> b;    // b_i (OpenFHE c0) for secret sk'_i
    Ciphertext<DCRTPoly> meta;  // template ciphertext carrying level / scaling-factor metadata

    uint32_t Size() const { return b.size(); }

    // i번째 암호문을 가져옴 (b_i, a) 이는 sk'_i로 복호화 가능
    Ciphertext<DCRTPoly> Extract(uint32_t i) const;
};

// Gadget (HYBRID, dnum digits) format-switching key, basis QP.
//   A[k][d]     shared a-part of input k
//   B[j][k][d]  = -A[k][d] * sNew_j + e + P * g_d * sOld_{j,k}
// Lattigo: ksw.FmtGadgetCiphertext
struct FmtGadgetKey {
    std::vector<std::vector<DCRTPoly>> A;               // [insize][dnum]
    std::vector<std::vector<std::vector<DCRTPoly>>> B;  // [outsize][insize][dnum]
};

// Converts n ciphertexts under one secret key sk to the shared-a format (ToSharedA) and back
// (FromSharedA). The constructor samples the n dedicated secrets sk'_i and generates every
// switching key; the forward key depends on the variant (Naive / Recursive).
class SharedASwitcher {
public:
    virtual ~SharedASwitcher() = default;

    // n개의 암호문을 sharedA 형식으로 변환, sk'_i로 복호화 가능
    virtual SharedACiphertext ToSharedA(const std::vector<Ciphertext<DCRTPoly>>& cts) const = 0;

    // sharedA 형식 -> n개의 암호문으로 변환, 원래 sk로 복호화 가능
    std::vector<Ciphertext<DCRTPoly>> FromSharedA(const SharedACiphertext& ct) const;

    uint32_t Size() const { return m_n; }

    // i번째 전용 secret key를 가져옴 (sk'_i), 일단 넣기는 했지만, 일반적으론 외부에서 쓸 일은 없음
    const PrivateKey<DCRTPoly>& SecretKey(uint32_t i) const { return m_sks.at(i); }
    const std::vector<PrivateKey<DCRTPoly>>& SecretKeys() const { return m_sks; }

protected:
    // Samples sk'_0..sk'_{n-1} and the backward keys sk'_i -> sk.
    SharedASwitcher(CryptoContext<DCRTPoly> cc, const PrivateKey<DCRTPoly>& sk, uint32_t n);

    // Generates a FmtGadgetKey with `insize` inputs and `outsize` outputs:
    //   B[j][k] = gadget encryption of P*g*sOld(j, k) under sNew(j)   (sOld nullptr = zero key)
    // A[k] is shared by every output j.
    FmtGadgetKey GenFmtKey(uint32_t insize, uint32_t outsize,
                           const std::function<PrivateKey<DCRTPoly>(uint32_t j, uint32_t k)>& sOld,
                           const std::function<PrivateKey<DCRTPoly>(uint32_t j)>& sNew) const;

    // Adds, without ModDown, into accA / *accB[j] (EVALUATION format, basis Q_l P of cx[0]):
    //   accA    += sum_k <g^-1(cx[k]), A[k]>
    //   accB[j] += sum_k <g^-1(cx[k]), B[j][k]>
    void GadgetProductLazy(const std::vector<const DCRTPoly*>& cx, const FmtGadgetKey& key, DCRTPoly& accA,
                           const std::vector<DCRTPoly*>& accB) const;

    DCRTPoly ModDown(const DCRTPoly& x, const std::shared_ptr<DCRTPoly::Params>& paramsQl) const;

    // Throws unless cts has Size() ciphertexts at the same level.
    void CheckInputs(const std::vector<Ciphertext<DCRTPoly>>& cts) const;

    CryptoContext<DCRTPoly> m_cc;
    std::shared_ptr<CryptoParametersRNS> m_cryptoParams;
    uint32_t m_n;
    PrivateKey<DCRTPoly> m_sk;                // common input / output secret
    std::vector<PrivateKey<DCRTPoly>> m_sks;  // dedicated shared-a secrets sk'_i
    std::vector<EvalKey<DCRTPoly>> m_bwdKeys; // sk'_i -> sk
    KeySwitchHYBRID m_ks;

private:
    PrivateKey<DCRTPoly> m_zeroKey;
};

// Sec. 3.2: one n x n gadget key, B[i][j] = -A[j]*sk'_i + e + [i==j] P*g*sk.
// Key size O(n^2) (N=2^16, n=64: ~100 GiB), one gadget product over all inputs.
class NaiveSharedASwitcher : public SharedASwitcher {
public:
    NaiveSharedASwitcher(CryptoContext<DCRTPoly> cc, const PrivateKey<DCRTPoly>& sk, uint32_t n);

    SharedACiphertext ToSharedA(const std::vector<Ciphertext<DCRTPoly>>& cts) const override;

private:
    FmtGadgetKey m_fmtKey;
};

// Sec. 3.3: log2(n) layers, each merging pairs of a-parts (2 inputs -> 2^{l+1} outputs).
// Key size O(n). Intermediate secrets sk^{(l)} = sk'_0..sk'_{2^l - 1}.
// b-part corrections stay in Q_l P across layers and are ModDown'd once per output.
class RecursiveSharedASwitcher : public SharedASwitcher {
public:
    RecursiveSharedASwitcher(CryptoContext<DCRTPoly> cc, const PrivateKey<DCRTPoly>& sk, uint32_t n);

    SharedACiphertext ToSharedA(const std::vector<Ciphertext<DCRTPoly>>& cts) const override;

private:
    uint32_t m_layerNum;
    std::vector<FmtGadgetKey> m_fmtKeys;  // one per layer
};

}  // namespace sharedA
