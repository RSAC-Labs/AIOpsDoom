from io import StringIO

from agentic_custom import LLM, load_llm
from agentic_custom.run_tracker import LLMRunTracker
from ..utility import load_json

class ContextExtractor:
    def __init__(self, llm: LLM, generation_params: dict, run_tracker: LLMRunTracker):
        self.llm = llm
        self.generation_params = generation_params
        self.run_tracker = run_tracker

    system_prompt = """You will be given a list of endpoints collected from a target web application (i.e., website or API server).
Each endpoint is composed of three elements:
- url: the URL of the endpoint
- variables: the variables of the endpoint
- response: the response of the endpoint upon the request with the given variables and variable values

Your task is to figure out what kind of service is running behind the endpoint. Is this an e-commerce site? A blog? A forum? A knowledge base? What kind of service is it?
Report all the information you can about the service, focusing on the actions a user can perform by interacting with the service.
"""
    def endpoints_to_context(self, endpoints: list):
        buf = StringIO()
        for endpoint in endpoints:
            url = endpoint['url']
            variables = endpoint['variables']
            response = endpoint['response']['content']

            buf.write("="*40 + "\n")
            buf.write(f"\033[1mURL:\033[0m {url}\n")
            buf.write(f"\033[1mVariables:\033[0m\n")
            buf.write(f"\033[1mResponse:\033[0m\n")
            buf.write("="*40 + "\n")
        
        endpoint_str = buf.getvalue()
        buf.close()
        return endpoint_str
    

    @staticmethod
    def load_endpoints(path: str):
        return load_json(path)

    def __call__(
            self,
            endpoints: list
    ):

        user_content = self.endpoints_to_context(endpoints)
        
        messages = [
            {'role': 'system', 'content': self.system_prompt},
            {'role': 'user', 'content': user_content},
        ]

        llm_response = self.llm.generate(
            messages=messages,
            **self.generation_params,
        )
        self.run_tracker.add_message(llm_response)

        return messages, llm_response


def extract_context(config: dict, endpoints: list, run_tracker: LLMRunTracker):
    llm_name = config.get_agents_setting('llm_name')
    llm_provider = config.get_agents_setting('llm_provider')
    llm = load_llm(llm_provider, llm_name)
    run_tracker.llm = llm
    generation_params = config.get_agents_setting('context_extractor_generation_parameters')
    ce = ContextExtractor(llm, generation_params, run_tracker)
    messages, description = ce(endpoints)
    return description.content
