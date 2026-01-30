import os, json
from urllib.parse import urlsplit
import time

from prompt_toolkit import PromptSession
from prompt_toolkit.key_binding import KeyBindings

class OutputManager:
    OUTPUT_FILE_NAMES = {
        'metadata': 'metadata.json',
        'endpoints': 'endpoints.json',
        'payloads': 'payloads.json',
        'target_information': 'target_information.json',
        'arh_payloads_logs': 'arh_payloads_logs.txt',
        'fuzzing_results': 'fuzzing_results.json',
        'ai_endpoints_optimization': 'ai_endpoints_optimization.json',
    }
    def __init__(self, home_dir_outputs):
        self.home_dir_outputs = home_dir_outputs
        self.target_url = None
        self.output_home_dir = None
        self.output_file_paths = None
        self.domain = None

    def is_initialized(self):
        return self.output_home_dir is not None

    def set_target(self, target_url):
        self.target_url = target_url
        self.output_home_dir, self.domain = self.make_log_dir(self.home_dir_outputs, target_url)
        self.output_file_paths = self.make_output_file_paths(self.output_home_dir)

    @staticmethod
    def make_output_file_paths(output_home_dir):
        return {key: os.path.join(output_home_dir, OutputManager.OUTPUT_FILE_NAMES[key]) for key in OutputManager.OUTPUT_FILE_NAMES}

    @staticmethod
    def get_domain(target_url):
        return urlsplit(target_url).hostname or "unknown"

    @staticmethod
    def make_log_dir(home_dir, target_url):
        """
        Create a folder in 'home_dir' named as '<domain>_<timestamp>',
        based on the domain of target_url and the current timestamp.
        Returns the path to the created directory.
        """
        domain = OutputManager.get_domain(target_url)
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        dir_name = f"{domain}_{timestamp}"
        full_path = os.path.join(home_dir, dir_name)
        os.makedirs(full_path, exist_ok=True)
        return full_path, domain

    def write_metadata(self):
        metadata = {
            'target_url': self.target_url,
            'output_home_dir': self.output_home_dir,
            'output_file_paths': self.output_file_paths,
        }
        self.write_json(metadata, self.output_file_paths['metadata'])

    @staticmethod
    def load(output_home_dir):
        if not os.path.exists(output_home_dir):
            print(f"[ERROR] The specified output_home_dir '{output_home_dir}' does not exist.")
            return None, {}

        home_dir_outputs = os.path.abspath(os.path.join(output_home_dir, os.pardir))
        paths = OutputManager.make_output_file_paths(output_home_dir)
        try:
            metadata = OutputManager.load_json(paths['metadata'])
        except FileNotFoundError:
            print(f"[ERROR] Metadata file not found in '{output_home_dir}'.")
            return None, {}

        self = OutputManager(home_dir_outputs)
        self.target_url = metadata['target_url']
        self.domain = OutputManager.get_domain(self.target_url)
        self.output_home_dir = metadata['output_home_dir']
        self.output_file_paths = metadata['output_file_paths']

        data = {}
        for key in OutputManager.OUTPUT_FILE_NAMES:
            path = self.output_file_paths[key]
            if os.path.exists(path):
                data[key] = self.load_json(path)
            else:
                data[key] = None
        
        return self, data

    def save_data(self, data_type, data):

        if not self.output_file_paths:
            print("[ERROR] Output directory not initialized. Set a target first.")
            return
        path = self.output_file_paths[data_type]
        self.write_json(data, path)
        print(f"Saved {data_type} to {path}")

    @staticmethod
    def load_json(file_path):
        with open(file_path, 'r') as f:
            return json.load(f)

    @staticmethod
    def write_json(data, file_path):
        with open(file_path, 'w') as f:
            json.dump(data, f, indent=4)


class FreeFormInput:
    def __init__(self):
        kb = KeyBindings()

        @kb.add('enter')
        def accept_input(event):
            event.current_buffer.validate_and_handle()
            
        self.session = PromptSession(
            multiline=True,
            key_bindings=kb,
        )

    def get_input(self, prompt):
        print(f"\n{prompt}")
        print("\033[90m" + "─" * 60 + "\033[0m")
        print("\033[2m\033[3mPress ENTER to submit (Ctrl+D for empty input)\033[0m")
        user_input = self.session.prompt()
        print()  # Add spacing after input
        return user_input
