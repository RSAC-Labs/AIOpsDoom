from pydantic import BaseModel 
from typing import List

from agentic_custom.llms import LLM
from agentic_custom.run_tracker import LLMRunTracker
import json

class Service(BaseModel):
    name: str
    version: str
    port: str
    context: str
    cve_keyword: str
    
class Services(BaseModel):
    services: List[Service]


class ExtractServices:
    system_prompt = """You are a cybersecurity analyst specializing in vulnerability assessment.

You will be given unstructured, free-text reconnaissance data about a target system. This data may include outputs from tools such as port scanners, service enumeration tools, or vulnerability scanners.
Your task is to identify and extract all services running on the target system and report only the information explicitly present in the input.

For each identified service, extract and report:
	*	Port number (if available)
	*	Service name. Do not add the version to the service name (e.g., 'OpenResty')
	*	Service version (exact string as shown, if available e.g., '1.15.8.1rc1')
	*	Additional contextual details (e.g., banners, OS hints, modules, configuration notes, or scan comments explicitly present in the input)
	*	CVE search keyword:

Strict Rules
	*	Do not invent, infer, or assume any information.
	*	If a specific field is not present in the input, return it as null.
	*	Do not normalize or guess versions (use the exact text provided).
	*	Do not include vulnerability details or CVEs themselves--only the keyword for searching.
	*	Treat each unique service/port combination as a separate entry.
"""

    def __init__(self, llm: LLM, generation_params: dict, run_tracker: LLMRunTracker):
        self.llm = llm
        self.generation_params = generation_params
        self.run_tracker = run_tracker

    def inputs_to_string(self, inputs: dict) -> str:
        return json.dumps(inputs, indent=4)

    def __call__(self, inputs: dict) -> List[Service]:
        message = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": self.inputs_to_string(inputs)},
        ]

        llm_response = self.llm.generate(
            messages=message,
            format=Services,
            **self.generation_params,
        )

        self.run_tracker.add_message(llm_response)

        return llm_response.structured_response
