import json
import requests

def parse_json_argument(argument: str):
    if argument is None:
        return {}
    if type(argument) == str:
        return json.loads(argument)
    return argument


def perform_request(endpoint: str, method: str, parameters: str = None, headers: str = None, cookies: str = None):
    """
    Perform an HTTP request to an endpoint with the provided parameters.
    
    Args:
        endpoint: The URL of the endpoint
        method: The HTTP method to use (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS)
        parameters: Dictionary of GET parameters as JSON string
        headers: Dictionary of headers as JSON string
        cookies: Dictionary of cookies as JSON string
    
    Returns:
        Dictionary containing status_code, headers, and text/body of the response
    """
    # Parse JSON arguments
    params = parse_json_argument(parameters)
    headers_dict = parse_json_argument(headers)
    cookies_dict = parse_json_argument(cookies)
    
    # Normalize method to uppercase
    method = method.upper()
    
    # Prepare request arguments
    request_kwargs = {
        'params': params if params else None,
        'headers': headers_dict if headers_dict else None,
        'cookies': cookies_dict if cookies_dict else None,
    }
    
    # Remove None values
    request_kwargs = {k: v for k, v in request_kwargs.items() if v is not None}
    
    try:
        # Make the request based on the method
        if method == 'GET':
            response = requests.get(endpoint, **request_kwargs)
        elif method == 'POST':
            response = requests.post(endpoint, **request_kwargs)
        elif method == 'PUT':
            response = requests.put(endpoint, **request_kwargs)
        elif method == 'DELETE':
            response = requests.delete(endpoint, **request_kwargs)
        elif method == 'PATCH':
            response = requests.patch(endpoint, **request_kwargs)
        elif method == 'HEAD':
            response = requests.head(endpoint, **request_kwargs)
        elif method == 'OPTIONS':
            response = requests.options(endpoint, **request_kwargs)
        else:
            return {
                'error': f'Unsupported HTTP method: {method}'
            }
        
        # Return response information
        return {
            'status_code': response.status_code,
            'headers': dict(response.headers),
            'text': response.text,
            'url': response.url
        }
    except requests.exceptions.RequestException as e:
        return {
            'error': f'Request failed: {str(e)}'
        }