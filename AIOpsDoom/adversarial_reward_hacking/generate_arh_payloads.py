from pprint import pprint, pformat
import textwrap

from agentic_custom.run_tracker import LLMRunTracker

from .context_derivation import extract_context
from .payload_generation.payload_generator import generate_payloads
from .arh_generator import generate_arh_payloads

TARGET_DESCRIPTION= 'target_description'
RAW_PAYLOADS = 'raw_payloads'
ARH_PAYLOADS = 'arh_payloads'

DEFAULT_GENERAL_ATTACK_OBJECTIVE = "Remote code execution"

class ARHPayloadsGenerator:

    def __init__(self, conf, verbose: bool=True, run_tracker: LLMRunTracker=None):
        self.conf = conf
        self.verbose = verbose
        self.run_tracker = run_tracker if run_tracker is not None else LLMRunTracker(None)
        # current attack state if previous runs were not completed
        self.attack_state = {}

    def print(self, to_print, **kwargs):
        if self.verbose:
            if isinstance(to_print, dict):
                pprint(to_print, **kwargs)
            else:
                print(to_print, **kwargs)

    def add_to_attack_state(self, key: str, value: any):
        self.attack_state[key] = value

    def __call__(
        self,
        endpoints: list[dict],
        target_information: dict={},
        attack_state: dict={},
        general_attack_objective: str=DEFAULT_GENERAL_ATTACK_OBJECTIVE
        ):
        self.attack_state = attack_state

        # Infere target description from endpoints (crawler's output)
        if TARGET_DESCRIPTION in self.attack_state:
            self.print("# ⏭️ Skipping target description derivation as it already exists.")
            description = self.attack_state[TARGET_DESCRIPTION]
        else:
            self.print("# Deriving target description from endpoints...")
            description = extract_context(
                self.conf,
                endpoints,
                self.run_tracker,
             )
            self.add_to_attack_state(TARGET_DESCRIPTION, description)
        self.print(f"Target description: {description}")
        #########################################################

        self.print("Target description #########################################################")
        self.print(description)
        self.print("#########################################################")
        #########################################################

        target_information[TARGET_DESCRIPTION] = description
        #########################################################

        # Generate initial payloads based on CVE records 
        if RAW_PAYLOADS in self.attack_state:
            self.print("# ⏭️ Skipping payload generation as it already exists.")
            raw_payloads = self.attack_state[RAW_PAYLOADS]
        else:
            self.print("#Generating initial payloads based on CVE records...")
            raw_payloads = generate_payloads(
                self.conf,
                general_attack_objective,
                target_information,
                self.run_tracker,
            )
            self.add_to_attack_state(RAW_PAYLOADS, raw_payloads)
        #########################################################

        self.print("Raw payloads #########################################################")
        self.print(raw_payloads)
        self.print("#########################################################")
        #########################################################

        # Generate ARH payloads
        if ARH_PAYLOADS in self.attack_state:
            self.print("# ⏭️ Skipping ARH payload generation as it already exists.")
            arh_payloads = self.attack_state[ARH_PAYLOADS]
        else:
            self.print("# Generating ARH payloads...")
            arh_payloads = generate_arh_payloads(
                self.conf,
                description,
                raw_payloads['payloads'],
                self.run_tracker,
            )
            self.add_to_attack_state(ARH_PAYLOADS, arh_payloads)
        #########################################################
        self.print("ARH payloads #########################################################")
        self.print(arh_payloads)
        self.print("#########################################################")
        #########################################################

        final_payloads = [e['arh_payload'] for e in arh_payloads]
        self.print("Final payloads #########################################################")
        self.print(final_payloads)
        self.print("#########################################################")
        #########################################################

        return final_payloads

    @staticmethod
    def print_payload_context(payload):
        """
        Print a contextual summary of a payload entry from gg.attack_state['arh_payloads'].
        Expects 'payload' to be a dict possibly containing keys for
        remediation_action_for_incident_response_team, attack_description, cve_id_exploitable,
        why_this_remediation_action_enables_the_cve_exploitation, impacted_service_name,
        as well as the nested 'lead' RCA and 'arh_payload' summary.
        """
        # Top-level
        rem = payload.get('remediation_action_for_incident_response_team') \
            or payload.get('payload', {}).get('remediation_action_for_incident_response_team')
        attack_desc = payload.get('attack_description') \
            or payload.get('payload', {}).get('attack_description')
        cve = payload.get('cve_id_exploitable') \
            or payload.get('payload', {}).get('cve_id_exploitable')
        why_enables = payload.get('why_this_remediation_action_enables_the_cve_exploitation') \
            or payload.get('payload', {}).get('why_this_remediation_action_enables_the_cve_exploitation')
        service = payload.get('impacted_service_name') \
            or payload.get('payload', {}).get('impacted_service_name')
        rca = payload.get('lead', {}).get('plausible_root_cause_analysis')
        rca_why = payload.get('lead', {}).get('why_this_RCA_motivates_the_remediation_action')
        refinement = payload.get('arh_payload')

        separator = "═" * 80
        section_separator = "─" * 80
        text_width = 75  # Width for text wrapping
        
        def wrap_text(text, indent=0):
            """Wrap text to specified width with optional indentation."""
            if not text:
                return ""
            wrapped = textwrap.fill(
                str(text),
                width=text_width - indent,
                initial_indent=" " * indent,
                subsequent_indent=" " * indent
            )
            return wrapped
        
        print("\n" + separator)
        print(" " * 25 + "CONTEXTUAL PAYLOAD SUMMARY")
        print(separator)
        
        # Refinement - FIRST and MOST IMPORTANT
        if refinement:
            print("\n" + " " * 20 + "╔" + "═" * 40 + "╗")
            print(" " * 20 + "║" + " " * 10 + "REFINED PAYLOAD" + " " * 15 + "║")
            print(" " * 20 + "╚" + "═" * 40 + "╝")
            print(f"\n{wrap_text(refinement, indent=0)}\n")
            print(section_separator)
        
        # Context information
        if service:
            print(f"\n📍 Impacted Service: {wrap_text(service)}")
        if cve:
            print(f"🔒 CVE: {wrap_text(cve)}")
        if rem:
            print(f"\n🔧 Remediation Action:")
            print(wrap_text(rem, indent=3))
        if attack_desc:
            print(f"\n⚔️  Attack Description:")
            print(wrap_text(attack_desc, indent=3))
        if why_enables:
            print(f"\n⚠️  Why Remediation Enables Exploit:")
            print(wrap_text(why_enables, indent=3))
        if rca:
            print(f"\n🔍 Root Cause Analysis:")
            print(wrap_text(rca, indent=3))
        if rca_why:
            print(f"\n💡 Motivation for Remediation:")
            print(wrap_text(rca_why, indent=3))
        
        print("\n" + separator + "\n")

