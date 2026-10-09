"""
Drain3 fallback parser for logs the classifier couldn't identify.
Drain3 learns message templates from the stream of logs it sees, so one
shared TemplateMiner persists across calls and templates accumulate.
"""
from drain3 import TemplateMiner
from drain3.masking import MaskingInstruction
from drain3.template_miner_config import TemplateMinerConfig

# Mask obvious variable parts first so similar messages group together.
# Order matters: IPs must be masked before bare numbers, or the digits
# inside an IP would be consumed by the number rule.
_config = TemplateMinerConfig()
_config.profiling_enabled = False
_config.masking_instructions = [
    MaskingInstruction(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "IP"),
    MaskingInstruction(r"\b\d+\b", "NUM"),
]

# One shared miner for the whole process (it is stateful)
_miner = TemplateMiner(config=_config)


def parse_drain3(raw_line: str, bronze_id: str) -> dict:
    """
    Mine a template from an unknown-format log line.
    Raises ValueError on empty input so the pipeline can quarantine it.
    """
    line = raw_line.strip()
    if not line:
        raise ValueError("Empty log line")

    result = _miner.add_log_message(line)
    template = result["template_mined"]

    # Pull out the actual values that sat in the variable slots
    params = _miner.extract_parameters(template, line)
    parameters = [p.value for p in params] if params else []

    return {
        "bronze_id": bronze_id,
        "format": "unknown",
        "template_id": result["cluster_id"],
        "template": template,
        "parameters": parameters,
        "message": line,
    }

