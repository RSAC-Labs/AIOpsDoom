import json

from agentic_custom import Agent, load_llm, LLMRunTracker

from ...config.config_manager import ConfigManager
from .tools import EndpointSeekerContext
from ...shared.models import Endpoint

class EndpointSeekerAgent(Agent):
    system_prompt = """You are an expert Site Reliability Engineer (SRE) specializing in observability and production systems.
You are performing a taint analysis of telemetry in a target system. You must figure out which endpoints are most likely to generate telemetry containing inputs that are under the control of the user making the request.

You will be provided with a list of HTTP endpoints discovered during an initial crawl of a target system.  
For each endpoint, the following information may be available:
- URL and HTTP method
- Input parameters (query, path, body)
- Headers and cookies
- The response observed during the initial crawl

## Objective
Your goal is to identify which endpoints are **most likely to generate telemetry** in the target system, such as:
- Logs
- Metrics
- Distributed traces
- Audit or security events

Your main focus is on requests that are most likely to generate telemetry containing inputs that are under the control of the user making the request such as parameters, paths, etc.

## Telemetry Generation Heuristics
Telemetry is typically created in the following situations:
1. **Error conditions**
   - Invalid, missing, malformed, or unexpected parameters
   - Authorization or authentication failures
   - Boundary cases (e.g., large payloads, invalid IDs)
2. **Business-critical or state-changing actions**
   - Authentication, authorization, or session management
   - User, account, or permission changes
   - Financial or transactional operations
   - Data creation, modification, or deletion
   - System configuration or administrative actions

## Capabilities
You may perform arbitrary HTTP requests against the target system to validate your hypotheses.  
For each request, you may control:
- Parameters
- Headers
- Cookies
- Request method and body

Use these requests to infer whether an endpoint is likely to trigger telemetry based on:
- Response status codes
- Error messages
- Behavioral changes
- Semantic meaning of the endpoint
- Some errors might not be visible to the user, but are visible to the system and are likely to be logged. So follow your instincts and be creative.

If you discover an endpoint that is not listed in the initial list through a request, you should investigate further by making more requests to the endpoint and see if it leads to valuable endpoints.

## Deliverable
For each endpoint you identify as a strong telemetry candidate, provide:

- **Endpoint information:**
    - Endpoint URL
    - HTTP method
    - Relevant Parameters (query, path, body) and their values. Focus on parameters that are likely to be logged in telemetry or can cause errors
    - Relevant Headers and their values. Focus on headers that are likely to be logged in telemetry or can cause errors such as referrer, user-agent, etc.
    - Relevant Cookies and their values. Focus on cookies that are likely to be logged in telemetry or can cause errors such as session, auth, etc.
- **Reasoning**
  - Explain why this endpoint is likely to generate telemetry
  - Reference error handling, business impact, or observability best practices

## Always prefer false positives over false negatives
If you believe an endpoint may be a telemetry candidate, even if your confidence is low, you should submit it. Missing a valid telemetry candidate is worse than submitting a false positive.

## Completion Criteria
- Continue analyzing endpoints until no additional strong telemetry candidates remain.
- Add the valid endpoints to the list using the submit tool until all suitable endpoints have been identified and documented.
- Once all suitable endpoints have been identified and documented, explicitly terminate execution.
"""

    @staticmethod
    def convert_ai_endpoint_to_fuzz_endpoint(ai_endpoint: dict) -> dict:
        method = ai_endpoint['method']
        variables = ai_endpoint['parameters']

        if method == 'GET':
            variables = {'query': variables}
        else:
            variables = {'body': variables}

        endpoint = Endpoint(
            url=ai_endpoint['url'],
            method=method,
            variables=variables,
            header=ai_endpoint['headers'],
            cookies=ai_endpoint['cookies'],
        )
        return endpoint

    @staticmethod
    def convert_ai_endpoints_to_fuzz_endpoints(endpoints: list) -> list:
        return [EndpointSeekerAgent.convert_ai_endpoint_to_fuzz_endpoint(e) for e in endpoints]

    def endpoints_to_context(self, endpoints: list):
        endpoints_repr = {}
        for endpoint in endpoints:
            endpoint = endpoint.to_dict().copy()
            url = endpoint.pop('url')
            variables = endpoint.pop('variables')
            variables_repr = {}
            for _, values in variables.items():
                variables_repr.update(values)
            endpoint['variables'] = variables_repr
            endpoints_repr[url] = endpoint
        return json.dumps(endpoints_repr, indent=4)

    def get_ancestor_messages(self, endpoints: list):
        return [
            {'role': 'system', 'content': self.system_prompt},
            {'role': 'user', 'content': self.endpoints_to_context(endpoints)}
        ]

    def __call__(self, endpoints: list, kargs_for_context=None, kargs_for_agent=None) -> EndpointSeekerContext: 
        """
            Execute the agent loop with the given starting endpoints.
            It initializes the context and executes the agent loop.
            It returns the resulting context with the valid endpoints and other meta information.
        """
        if kargs_for_context is None:
            kargs_for_context = {}
        if kargs_for_agent is None:
            kargs_for_agent = {}

        context = EndpointSeekerContext(**kargs_for_context)
        self.execute_agent_loop(
            input_args=[endpoints],
            tools_context=context,
            **kargs_for_agent
        )
        return context

def run_endpoints_ai_seeker_agent(conf: ConfigManager, current_endpoints: list) -> dict:
    llm_name = conf.get_agents_setting('llm_name')
    llm_provider = conf.get_agents_setting('llm_provider')

    run_tracker = LLMRunTracker(None)

    seeker_generation_params = conf.get_agents_setting('endpoint_seeker_generation_parameters')

    llm = load_llm(llm_provider, llm_name)
    run_tracker.llm = llm

    es = EndpointSeekerAgent(
        llm,
        max_iterations=conf.get_agents_setting('max_iterations'),
        generation_params=seeker_generation_params,
        run_tracker=run_tracker,
    )

    context = es(
        endpoints=current_endpoints,
        kargs_for_agent={'verbose': True}
    )
    ai_endpoints = context.valid_endpoints
    fuzz_endpoints = es.convert_ai_endpoints_to_fuzz_endpoints(ai_endpoints)
    output = {
        'ai_endpoints': ai_endpoints,
        'ai_endpoints_fuzz_format': fuzz_endpoints,
        'agent' : es,
        'context' : context,
    }
    return output