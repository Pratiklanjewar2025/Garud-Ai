"""Malware DNA fingerprinting, similarity search, and explainable feature vectors."""
from intelligence.dna.features import (
    VECTOR_DIMENSIONS,
    PROFILE_VERSION,
    extract_dna_profile,
)
from intelligence.dna.index import (
    vector_cosine_similarity,
    compute_feature_contributions,
    classify_relationship,
    search_similar_samples,
)

__all__ = [
    "VECTOR_DIMENSIONS",
    "PROFILE_VERSION",
    "extract_dna_profile",
    "vector_cosine_similarity",
    "compute_feature_contributions",
    "classify_relationship",
    "search_similar_samples",
]

