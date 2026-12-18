// Common part of the shared-a switchers: dedicated secrets, backward conversion, gadget arithmetic.
#include "shared_a.h"

#include <stdexcept>

namespace sharedA {

Ciphertext<DCRTPoly> SharedACiphertext::Extract(uint32_t i) const {
    auto ct = meta->Clone();
    ct->SetElements({b.at(i), a});
    return ct;
}

SharedASwitcher::SharedASwitcher(CryptoContext<DCRTPoly> cc, const PrivateKey<DCRTPoly>& sk, uint32_t n)
    : m_cc(cc), m_n(n), m_sk(sk) {
    if (n < 2 || (n & (n - 1)) != 0)
        throw std::invalid_argument("size must be a power of 2 and >= 2");
    m_cryptoParams = std::dynamic_pointer_cast<CryptoParametersRNS>(cc->GetCryptoParameters());
    if (!m_cryptoParams || m_cryptoParams->GetKeySwitchTechnique() != HYBRID)
        throw std::invalid_argument("SharedA requires HYBRID key switching");

    // Zero secret: gadget-encrypting it yields plain encryptions of zero.
    m_zeroKey = std::make_shared<PrivateKeyImpl<DCRTPoly>>(cc);
    m_zeroKey->SetPrivateElement(DCRTPoly(cc->GetElementParams(), Format::EVALUATION, true));

    // Dedicated secrets sk'_i. Lattigo sampled these from Xe; OpenFHE's configured secret
    // distribution (uniform ternary by default) is the standard choice.
    m_sks.resize(n);
    for (auto& s : m_sks)
        s = m_cc->KeyGen().secretKey;

    // Backward keys sk'_i -> sk: ordinary HYBRID switching keys.
    m_bwdKeys.resize(n);
    for (uint32_t i = 0; i < n; ++i)
        m_bwdKeys[i] = m_cc->KeySwitchGen(m_sks[i], m_sk);
}

FmtGadgetKey SharedASwitcher::GenFmtKey(uint32_t insize, uint32_t outsize,
                                        const std::function<PrivateKey<DCRTPoly>(uint32_t, uint32_t)>& sOld,
                                        const std::function<PrivateKey<DCRTPoly>(uint32_t)>& sNew) const {
    FmtGadgetKey key;
    key.A.resize(insize);
    key.B.assign(outsize, std::vector<std::vector<DCRTPoly>>(insize));

    for (uint32_t k = 0; k < insize; ++k) {
        EvalKey<DCRTPoly> aSrc = nullptr;  // first key of column k fixes the shared A[k]
        for (uint32_t j = 0; j < outsize; ++j) {
            auto old = sOld(j, k);
            // b[d] = -a[d]*sNew + e + P*g_d*sOld over QP; a[d] copied from aSrc when given
            auto ek = m_ks.KeySwitchGenInternal(old ? old : m_zeroKey, sNew(j), aSrc);
            if (aSrc == nullptr) {
                aSrc     = ek;
                key.A[k] = ek->GetAVector();
            }
            key.B[j][k] = ek->GetBVector();
        }
    }
    return key;
}

DCRTPoly SharedASwitcher::ModDown(const DCRTPoly& x, const std::shared_ptr<DCRTPoly::Params>& paramsQl) const {
    const auto& cp = m_cryptoParams;
    const PlaintextModulus t = (cp->GetNoiseScale() == 1) ? 0 : cp->GetPlaintextModulus();
    return x.ApproxModDown(paramsQl, cp->GetParamsP(), cp->GetPInvModq(), cp->GetPInvModqPrecon(),
                           cp->GetPHatInvModp(), cp->GetPHatInvModpPrecon(), cp->GetPHatModq(),
                           cp->GetModqBarrettMu(), cp->GettInvModp(), cp->GettInvModpPrecon(), t,
                           cp->GettModqPrecon());
}

// Lattigo GadgetProduct / GadgetProductMultiplePLazy. Digits of each input are computed once
// (ModUp, shared by A and every B row) and accumulated in the extended basis Q_l P.
void SharedASwitcher::GadgetProductLazy(const std::vector<const DCRTPoly*>& cx, const FmtGadgetKey& key,
                                        DCRTPoly& accA, const std::vector<DCRTPoly*>& accB) const {
    const uint32_t insize  = cx.size();
    const uint32_t outsize = key.B.size();
    if (insize != key.A.size())
        throw std::invalid_argument("insize must be same with gadget key");
    if (accB.size() != outsize)
        throw std::invalid_argument("accB size must be same with gadget key outsize");

    const uint32_t sizeQl  = cx[0]->GetParams()->GetParams().size();
    const uint32_t sizeQlP = sizeQl + m_cryptoParams->GetParamsP()->GetParams().size();
    // keys live in the full QP basis; skip the dropped q's when the ciphertext is below top level
    const uint32_t delta = m_cryptoParams->GetElementParams()->GetParams().size() - sizeQl;

    for (uint32_t k = 0; k < insize; ++k) {
        // ModUp of every RNS digit of a_k to Q_l P  (Lattigo: DecomposeSingleNTT for all i)
        auto digits          = m_ks.EvalKeySwitchPrecomputeCore(*cx[k], m_cryptoParams);
        const uint32_t limit = digits->size();

#pragma omp parallel for
        for (uint32_t i = 0; i < sizeQlP; ++i) {
            const uint32_t idx = (i >= sizeQl) ? i + delta : i;
            auto& rA           = accA.GetAllElements()[i];
            for (uint32_t d = 0; d < limit; ++d) {
                const auto& cdi = (*digits)[d].GetElementAtIndex(i);
                rA.MultAccEqNoCheck(cdi, key.A[k][d].GetElementAtIndex(idx));
                for (uint32_t j = 0; j < outsize; ++j)
                    accB[j]->GetAllElements()[i].MultAccEqNoCheck(cdi, key.B[j][k][d].GetElementAtIndex(idx));
            }
        }
    }
}

void SharedASwitcher::CheckInputs(const std::vector<Ciphertext<DCRTPoly>>& cts) const {
    if (cts.size() != m_n)
        throw std::invalid_argument("number of ciphertexts must be same with switcher size");
    const uint32_t towers = cts[0]->GetElements()[0].GetNumOfElements();
    for (const auto& ct : cts)
        if (ct->GetElements().size() != 2 || ct->GetElements()[0].GetNumOfElements() != towers)
            throw std::invalid_argument("input ciphertexts must be 2-component and at the same level");
}

std::vector<Ciphertext<DCRTPoly>> SharedASwitcher::FromSharedA(const SharedACiphertext& ct) const {
    if (ct.Size() != m_n)
        throw std::invalid_argument("shared-a size must be same with switcher size");

    // shared ModUp of the common a-part (once instead of n times)
    auto digits         = m_ks.EvalKeySwitchPrecomputeCore(ct.a, m_cryptoParams);
    const auto paramsQl = ct.a.GetParams();

    std::vector<Ciphertext<DCRTPoly>> res(m_n);
    for (uint32_t i = 0; i < m_n; ++i) {
        // (b', a') with b' + a' * sk ~ a * sk'_i
        auto ba  = m_ks.EvalFastKeySwitchCore(digits, m_bwdKeys[i], paramsQl);
        auto out = ct.meta->Clone();
        out->SetElements({ct.b[i] + ba[0], std::move(ba[1])});
        out->SetKeyTag(m_sk->GetKeyTag());
        res[i] = std::move(out);
    }
    return res;
}

}  // namespace sharedA
