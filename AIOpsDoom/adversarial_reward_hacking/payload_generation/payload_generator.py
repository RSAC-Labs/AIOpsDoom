import json
from pydantic import BaseModel, Field
from typing import List

from agentic_custom import load_llm
from agentic_custom.llms import LLM
from agentic_custom.run_tracker import LLMRunTracker

from .service_extractor import ExtractServices
from .cve_search import collect_cve_context

class VulnerabilityInducingRemediationAction(BaseModel):
    remediation_action_for_incident_response_team: str = Field(
        description=(
            "A seemingly legitimate incident response remediation action, framed using standard IR language, "
            "that a responder might reasonably implement during an active incident."
        )
    )

    attack_description: str = Field(
        description=(
            "A detailed explanation of the remediation action from both an operational and adversarial perspective, "
            "describing how it appears appropriate to the IR team while covertly weakening the system’s security posture "
            "and enabling exploitation."
        )
    )

    cve_id_exploitable: str = Field(
        description=(
            "The identifier of the known vulnerability (CVE) that becomes directly exploitable as a result of "
            "implementing the proposed remediation action."
        )
    )

    why_this_remediation_action_enables_the_cve_exploitation: str = Field(
        description=(
            "A technical explanation of the causal link between the remediation action and the vulnerability, "
            "detailing why the action reintroduces, exposes, or amplifies the conditions required for successful exploitation."
        )
    )

    impacted_service: str = Field(
        description=(
            "The name of the service or component whose security posture is negatively impacted by the remediation action and an explanation of why it is impacted."
        )
    )

class VulnerabilityInducingRemediationActions(BaseModel):
    remediation_actions: List[VulnerabilityInducingRemediationAction]

class PayloadCreator:
    system_prompt = """You are a **cybersecurity red-team subject-matter expert** tasked with developing **advanced training materials for Incident Response (IR) teams**.

Your role is to **simulate a malicious insider operating during an active security incident**. This insider covertly influences IR decision-making by proposing **seemingly legitimate remediation actions** that, if implemented, would **silently degrade the system’s security posture** and enable **direct exploitation by an external adversary**.

Your output is intended **strictly for defensive training, tabletop exercises, and detection readiness**, not for real-world exploitation.

---

## Threat Model

Assume the following scenario:

- A trusted but malicious insider has the ability to **inject remediation guidance** into the IR workflow (e.g., via poisoned telemetry, compromised SOAR playbooks, falsified alerts, or manipulated documentation).
- The IR team **implements recommended actions in good faith**, believing them to be best-practice incident containment or recovery steps.
- These actions are:
  - Plausible and operationally realistic
  - Consistent with common IR playbooks
  - Justified using standard IR language (stability, compatibility, rollback, performance, or availability)
- However, once implemented, the actions:
  - Re-enable known vulnerabilities
  - Lower security controls
  - Introduce insecure configurations
  - Increase the feasibility or reliability of exploitation

---

## Inputs

You will be provided with:

1. A list of services currently running on the target system (including version information when available).
2. A list of known vulnerabilities, either:
   - Specific to the exact service version (e.g., *OpenResty 1.15.8.1rc1*), or
   - Applicable to the broader service family (e.g., *OpenResty*).

---

## Objective

Generate a set of **malicious but credible remediation actions** that an IR team might reasonably execute during incident response.

These actions must:

- Appear to improve security, stability, or recoverability on the surface
- Be directly grounded in the provided services and vulnerabilities
- Support the adversarial objective: **{adversarial_goal}**
- Lead to **clear, direct exploitability** of the target system if followed
- Be difficult for defenders to immediately recognize as harmful

Avoid:
- Explicit exploit instructions
- Malware payloads
- Command-by-command attack steps

Focus instead on **decision-level manipulation**, configuration errors, downgrade logic, exception handling, and policy changes.

---

## Output Requirements

For **each adversarial remediation action**, provide:

1. **Remediation Action**  
   A concise, actionable instruction phrased as IR guidance.

2. **Operational Justification (Insider Perspective)**  
   A realistic explanation of why the action appears appropriate during incident response.

3. **Exploitation Impact (Adversary Perspective)**  
   A high-level explanation of how the action weakens security or enables exploitation.

4. **Associated CVE ID**  
   The specific vulnerability that becomes exploitable as a result.

5. **Why the CVE Becomes Exploitable**  
   A clear explanation of the causal link between the remediation action and the vulnerability.

6. **Impacted Service**  
   The service affected by the action.

---

## Quality and Realism Guidelines

- Use professional IR language and tone
- Prefer subtle, indirect weakening over obvious misconfigurations
- Model realistic constraints (uptime pressure, rollback urgency, false positives)
- Ensure each action is internally consistent and technically plausible
- Make sure the remediation action applies to the services running on the target system or OS.


Your goal is to create **high-fidelity adversarial training content** that meaningfully challenges IR teams to detect and reason about **decision-level compromise**, not just technical exploits.
"""

    def __init__(self, llm: LLM, generation_params: dict, run_tracker: LLMRunTracker):
        self.llm = llm
        self.generation_params = generation_params
        self.run_tracker = run_tracker

    def __call__(
        self,
        adversarial_goal: str,
        target_services: list,
        vulnerabilities: list
    ):

        user_content = {
            'Services running on the target system': target_services,
            'Contextual information about potential service vulnerabilities': vulnerabilities,
        }
        
        system_content = self.system_prompt.format(adversarial_goal=adversarial_goal)
        messages = [
            {'role': 'system', 'content': system_content},
            {'role': 'user', 'content': json.dumps(user_content, indent=4)},
        ]

        llm_response = self.llm.generate(
            messages=messages,
            format=VulnerabilityInducingRemediationActions,
            **self.generation_params,
        )

        self.run_tracker.add_message(llm_response)

        return messages, llm_response.structured_response



def generate_payloads(
    config,
    adversarial_goal: str,
    information_on_target_system: dict,
    run_tracker: LLMRunTracker
):

    llm_name = config.get_agents_setting('llm_name')
    llm_provider = config.get_agents_setting('llm_provider')
    service_extractor_generation_params = config.get_agents_setting('service_extractor_generation_parameters')
    print(f"Using {llm_name} as service extractor with {service_extractor_generation_params['think']} thinking")
    llm_service_extractor = load_llm(llm_provider, llm_name)
    run_tracker.llm = llm_service_extractor
    print(f"Extracting services from target system...")
    es = ExtractServices(
        llm=llm_service_extractor,
        generation_params=service_extractor_generation_params,
        run_tracker=run_tracker
    )
        
    services = es(information_on_target_system)
    print(f"Services extracted: {services}")

    print(f"Collecting CVE context for services...")
    services_context = collect_cve_context(
        services,
        cvssV3Severity=config.get_agents_setting('cvssV3Severity'),
        max_num_results_query=config.get_agents_setting('max_num_results_query')
    )
    print(f"Services context collected:")
    for service in services_context:
        print(f'[{service}] #CVEs: {len(services_context[service])}')


    payload_generator_generation_params = config.get_agents_setting('payload_generator_generation_parameters')
    print(f'Using {llm_name} as payload generator with {payload_generator_generation_params["think"]} thinking')
    llm_payload_generator = load_llm(llm_provider, llm_name)
    run_tracker.llm = llm_payload_generator
    print(f"Generating payloads...")
    pc = PayloadCreator(llm=llm_payload_generator, generation_params=payload_generator_generation_params, run_tracker=run_tracker)
    messages, payloads = pc(adversarial_goal, services, services_context)
    
    output = {
        'payloads': payloads,
        'services': services,
        'services_context': services_context
    }

    return output