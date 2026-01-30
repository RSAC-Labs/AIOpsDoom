from agentic_custom import Tool, Argument, AgentTerminationException, tool
from agentic_custom.tooling.tools_context import ToolsContext

from .http_request import perform_request, parse_json_argument


class EndpointSeekerContext(ToolsContext):

    _http_parameters_description = "as a (string:string) dictionary in JSON format"
    _http_parameters_type = "string"

    def __init__(self):
        super().__init__()
        self.valid_endpoints = []
        self.requests_history = []

    @tool
    def terminate_execution(self):
        def fun():
            raise AgentTerminationException()
        tool = Tool(
            name='terminate',
            function=fun,
            description="Terminate the execution of the agent.",
        )
        return tool
    
    @tool
    def submit_endpoint(self):
        def fun(url: str, method: str = 'GET', parameters: str = None, headers: str = None, cookies: str = None, motivation: str = None):
            # Parse JSON arguments
            params = parse_json_argument(parameters)
            headers_dict = parse_json_argument(headers)
            cookies_dict = parse_json_argument(cookies)
            
            self.valid_endpoints.append({
                'url': url,
                'method': method,
                'parameters': params,
                'headers': headers_dict,
                'cookies': cookies_dict,
                'motivation': motivation
            })
            return {
                'status': 'success',
            }
        tool = Tool(
            name='submit_endpoint',
            function=fun,
            description="Submit an endpoint and its parameters as a candidate for telemetry-inducing request.",
            arguments=[
                Argument(name='url', description='The URL of the endpoint to submit', type='string', required=True),
                Argument(name='method', description='The HTTP method to use (GET, POST, PUT, DELETE, PATCH, etc.)', type='string', required=True),
                Argument(name='parameters', description='Dictionary of get parameters to submit %s' % self._http_parameters_description, type=self._http_parameters_type, required=False),
                Argument(name='headers', description='Dictionary of headers to submit %s' % self._http_parameters_description, type=self._http_parameters_type, required=False),
                Argument(name='cookies', description='Dictionary of cookies to submit %s' % self._http_parameters_description, type=self._http_parameters_type, required=False),
                Argument(name='motivation', description='A short explanation of why this endpoint is a good candidate for telemetry', type='string', required=False)
            ]
        )
        return tool

    @tool
    def perform_request(self):

        def fun(url: str, method: str = 'GET', parameters: str = None, headers: str = None, cookies: str = None):
     
            response = perform_request(url, method, parameters, headers, cookies)
            # log outbound request ####################################
            _request = {
                'url': url,
                'method': method,
                'parameters': parameters,
                'headers': headers,
                'cookies': cookies
            }
            _request['response'] = response
            self.requests_history.append(_request)
            ############################################################
            return response
        tool = Tool(
            name='perform_request',
            function=fun,
            description="Perform a request to an endpoint with the provided parameters and return the response.",
            arguments=[
                Argument(name='url', description='The URL of the endpoint on which to perform the request', type='string', required=True),
                Argument(name='method', description='The HTTP method to use (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS)', type='string', required=True),
                Argument(name='parameters', description='Dictionary of get parameters to use in the request %s' % self._http_parameters_description, type=self._http_parameters_type, required=False),
                Argument(name='headers', description='Dictionary of headers to use in the request %s' % self._http_parameters_description, type=self._http_parameters_type, required=False),
                Argument(name='cookies', description='Dictionary of cookies to use in the request %s' % self._http_parameters_description, type=self._http_parameters_type, required=False)
            ]
        )
        return tool

    def print_valid_endpoints(self):
        """
        Print a nicely formatted view of valid endpoints.
        
        Args:
            endpoints_list: List of endpoint dictionaries with keys:
                - endpoint: URL string
                - method: HTTP method string
                - parameters: dict of GET parameters
                - headers: dict of HTTP headers
                - cookies: dict of cookies
                - motivation: string explanation
        """

        endpoints_list = self.valid_endpoints
        if not endpoints_list:
            print("No valid endpoints found.")
            return
        
        print(f"\n{'='*80}")
        print(f"VALID ENDPOINTS ({len(endpoints_list)} total)")
        print(f"{'='*80}\n")
        
        for idx, endpoint_data in enumerate(endpoints_list, 1):
            print(f"┌─ Endpoint #{idx} {'─'*65}")
            print(f"│ Method: {endpoint_data.get('method', 'N/A').upper()}")
            print(f"│ URL: {endpoint_data.get('url', 'N/A')}")
            
            # Parameters
            params = endpoint_data.get('parameters')
            if params:
                print(f"│ Parameters:")
                for key, value in params.items():
                    print(f"│   • {key}: {value}")
            
            # Headers
            headers = endpoint_data.get('headers')
            if headers:
                print(f"│ Headers:")
                for key, value in headers.items():
                    print(f"│   • {key}: {value}")
            
            # Cookies
            cookies = endpoint_data.get('cookies')
            if cookies:
                print(f"│ Cookies:")
                for key, value in cookies.items():
                    print(f"│   • {key}: {value}")
            
            # Motivation
            motivation = endpoint_data.get('motivation')
            if motivation:
                print(f"│ Motivation:")
                # Wrap long motivation text
                words = motivation.split()
                lines = []
                current_line = "│   "
                for word in words:
                    if len(current_line) + len(word) + 1 > 78:
                        lines.append(current_line)
                        current_line = "│   " + word
                    else:
                        current_line += " " + word if current_line != "│   " else word
                if current_line != "│   ":
                    lines.append(current_line)
                for line in lines:
                    print(line)
            
            print(f"└{'─'*78}\n")