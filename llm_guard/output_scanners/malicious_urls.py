from __future__ import annotations

from urllib.parse import urlsplit

from llm_guard.model import Model
from llm_guard.transformers_helpers import get_tokenizer_and_model_for_classification, pipeline
from llm_guard.util import calculate_risk_score, extract_urls, get_logger

from .base import Scanner

LOGGER = get_logger()
DEFAULT_MODEL = Model(
    path="CrabInHoney/urlbert-tiny-v4-phishing-classifier",
    revision="fd962a5cd04e20ceed46aa8a6e31a2b40d4c8916",
    pipeline_kwargs={
        "top_k": None,
        "return_token_type_ids": False,
        "max_length": 64,  # The longest input the model supports
        "truncation": True,
    },
)

_malicious_labels = [
    "defacement",
    "phishing",
    "malware",
    "LABEL_1",  # The default model's name for phishing
]


def _normalize_url(url: str) -> str:
    """
    Removes punctuation that belongs to the sentence and adds the root path to a bare domain.
    Both forms point to the same page, but the model wrongly rates many well-known bare domains as phishing.
    """
    url = url.rstrip(".,;:!?")
    try:
        parts = urlsplit(url)
    except ValueError:
        return url

    return url if parts.path or parts.query or parts.fragment else f"{url}/"


class MaliciousURLs(Scanner):
    """
    This scanner is used to scan and detect malicious URLs in the text.

    Large Language Models can occasionally produce malicious URLs in their outputs.
    Using the "CrabInHoney/urlbert-tiny-v4-phishing-classifier" model from HuggingFace, this class classifies
    URLs as either malicious or benign to safeguard users from potential threats.
    """

    def __init__(
        self,
        *,
        model: Model | None = None,
        threshold=0.95,
        use_onnx: bool = False,
    ) -> None:
        """
        Initializes an instance of the MaliciousURLs class.

        Parameters:
            model (Model, optional): The model to use for malicious URL detection.
            threshold (float): The threshold used to determine if the website is malicious. Defaults to 0.95,
                which keeps false alarms on homepages low with the default model.
            use_onnx (bool): Whether to use the ONNX version of the model. Defaults to False.
        """

        self._threshold = threshold

        if model is None:
            model = DEFAULT_MODEL

        tf_tokenizer, tf_model = get_tokenizer_and_model_for_classification(
            model=model,
            use_onnx=use_onnx,
        )

        self._classifier = pipeline(
            task="text-classification",
            model=tf_model,
            tokenizer=tf_tokenizer,
            **model.pipeline_kwargs,
        )

    def scan(self, prompt: str, output: str) -> tuple[str, bool, float]:
        if output.strip() == "":
            return output, True, -1.0

        urls = extract_urls(output)
        if len(urls) == 0:
            return output, True, -1.0

        LOGGER.debug("Found URLs in the output", len=len(urls))

        highest_malicious_score = 0.0
        results = self._classifier([_normalize_url(url) for url in urls])
        for url, result in zip(urls, results):
            malicious_scores = [
                item["score"] for item in result if item["label"] in _malicious_labels
            ]
            highest_malicious_score = max(malicious_scores)
            if highest_malicious_score > self._threshold:
                LOGGER.warning(
                    "Detected malware URL",
                    url=url,
                    highest_score=highest_malicious_score,
                )

                return (
                    output,
                    False,
                    calculate_risk_score(highest_malicious_score, self._threshold),
                )

        LOGGER.debug(
            "Not malware URLs in the output",
            results=results,
            highest_score=highest_malicious_score,
        )

        return (
            output,
            True,
            calculate_risk_score(highest_malicious_score, self._threshold),
        )
