// Recursive FmtSwitch (paper Sec. 3.3).
#include "shared_a.h"

namespace sharedA {

RecursiveSharedASwitcher::RecursiveSharedASwitcher(CryptoContext<DCRTPoly> cc, const PrivateKey<DCRTPoly>& sk,
                                                   uint32_t n)
    : SharedASwitcher(cc, sk, n), m_layerNum(0) {
    while ((1u << m_layerNum) < n)
        ++m_layerNum;

    // Layer l: 2 inputs -> 2^{l+1} outputs. Output i (key sk'_i) comes from input i / 2^l,
    // whose key at that position was sk^{(l)}_{i mod 2^l}  (sk^{(0)} = sk, sk^{(l)}_j = sk'_j).
    m_fmtKeys.resize(m_layerNum);
    for (uint32_t l = 0; l < m_layerNum; ++l) {
        const uint32_t half = 1u << l;
        m_fmtKeys[l]        = GenFmtKey(
            2, 2 * half,
            [&](uint32_t i, uint32_t k) -> PrivateKey<DCRTPoly> {
                if (k != i / half)
                    return nullptr;
                return (l == 0) ? m_sk : m_sks[i % half];
            },
            [&](uint32_t i) { return m_sks[i]; });
    }
}

SharedACiphertext RecursiveSharedASwitcher::ToSharedA(const std::vector<Ciphertext<DCRTPoly>>& cts) const {
    CheckInputs(cts);

    std::vector<DCRTPoly> valueAs(m_n);
    for (uint32_t i = 0; i < m_n; ++i)
        valueAs[i] = cts[i]->GetElements()[1];

    const auto paramsQl  = valueAs[0].GetParams();
    const auto paramsQlP = valueAs[0].GetExtendedCRTBasis(m_cryptoParams->GetParamsP());

    // b-part corrections of all layers, kept in Q_l P (ModDown is linear up to rounding,
    // so one ModDown of the sum replaces log2(n) ModDowns per output).
    std::vector<DCRTPoly> accB(m_n, DCRTPoly(paramsQlP, Format::EVALUATION, true));
    std::vector<DCRTPoly*> accBPtr;

    for (uint32_t l = 0; l < m_layerNum; ++l) {
        const uint32_t size   = 2u << l;
        const uint32_t bundle = m_n / size;
        accBPtr.resize(size);
        for (uint32_t b = 0; b < bundle; ++b) {
            for (uint32_t i = 0; i < size; ++i)
                accBPtr[i] = &accB[size * b + i];
            // pair (2b, 2b+1) of a-parts -> one a-part, written to slot b (already consumed).
            // The a-part must come back to Q_l: the next layer decomposes it.
            DCRTPoly accA(paramsQlP, Format::EVALUATION, true);
            GadgetProductLazy({&valueAs[2 * b], &valueAs[2 * b + 1]}, m_fmtKeys[l], accA, accBPtr);
            valueAs[b] = ModDown(accA, paramsQl);
        }
    }

    SharedACiphertext res;
    res.meta = cts[0];
    res.a    = std::move(valueAs[0]);
    res.b.resize(m_n);
    for (uint32_t i = 0; i < m_n; ++i)
        res.b[i] = cts[i]->GetElements()[0] + ModDown(accB[i], paramsQl);
    return res;
}

}  // namespace sharedA
