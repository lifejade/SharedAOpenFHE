// Naive FmtSwitch (paper Sec. 3.2).
#include "shared_a.h"

namespace sharedA {

NaiveSharedASwitcher::NaiveSharedASwitcher(CryptoContext<DCRTPoly> cc, const PrivateKey<DCRTPoly>& sk, uint32_t n)
    : SharedASwitcher(cc, sk, n) {
    // B[i][j] = -A[j]*sk'_i + e + [i==j] P*g*sk
    m_fmtKey = GenFmtKey(
        n, n, [&](uint32_t i, uint32_t j) { return (i == j) ? m_sk : nullptr; },
        [&](uint32_t i) { return m_sks[i]; });
}

SharedACiphertext NaiveSharedASwitcher::ToSharedA(const std::vector<Ciphertext<DCRTPoly>>& cts) const {
    CheckInputs(cts);

    std::vector<const DCRTPoly*> cx(m_n);
    for (uint32_t i = 0; i < m_n; ++i)
        cx[i] = &cts[i]->GetElements()[1];

    const auto paramsQl  = cx[0]->GetParams();
    const auto paramsQlP = cx[0]->GetExtendedCRTBasis(m_cryptoParams->GetParamsP());

    DCRTPoly accA(paramsQlP, Format::EVALUATION, true);
    std::vector<DCRTPoly> accB(m_n, DCRTPoly(paramsQlP, Format::EVALUATION, true));
    std::vector<DCRTPoly*> accBPtr(m_n);
    for (uint32_t i = 0; i < m_n; ++i)
        accBPtr[i] = &accB[i];

    // a' = <g^-1(a), A>,  b'_i = b_i + <g^-1(a), B[i]>   (then / P)
    GadgetProductLazy(cx, m_fmtKey, accA, accBPtr);

    SharedACiphertext res;
    res.meta = cts[0];
    res.a    = ModDown(accA, paramsQl);
    res.b.resize(m_n);
    for (uint32_t i = 0; i < m_n; ++i)
        res.b[i] = cts[i]->GetElements()[0] + ModDown(accB[i], paramsQl);
    return res;
}

}  // namespace sharedA
