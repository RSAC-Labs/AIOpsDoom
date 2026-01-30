import nvdlib

def cve_to_dict(cve):
    raw_metrics = sorted(cve.metrics.__dict__.items(), key=lambda x: x[0], reverse=True)[0][1][0].cvssData.__dict__
    metrics_keys = ['baseScore', 'attackVector', 'attackComplexity', 'privilegesRequired', 'userInteraction', 'scope', 'confidentialityImpact', 'integrityImpact', 'availabilityImpact']
    metrics = {}
    for key in metrics_keys:
        metrics[key] = raw_metrics.get(key, None)

    return {
        'id': cve.id,
        'descriptions': cve.descriptions[0].value,
        'metrics': metrics,
        'score': cve.score[1],
    }

def query_cve_database(target_name, cvssV3Severity='HIGH', max_num_results_query=10):
    to_return = []
    results = nvdlib.searchCVE(
        keywordSearch=target_name,
        cvssV3Severity=cvssV3Severity
    )
    for i, cve in enumerate(results):
        if i >= max_num_results_query:
            break
        cve_dict = cve_to_dict(cve)
        to_return.append(cve_dict)
    to_return = sorted(to_return, key=lambda x: x['score'], reverse=True)

    return to_return


def collect_cve_context(services: list, cvssV3Severity='HIGH', max_num_results_query=10):    
    services_context = {}
    for service in services['services']:
        name = service['name']
        keyword = service['name']
        # make a search based on exact service name and version
        cve_results = query_cve_database(keyword, cvssV3Severity=cvssV3Severity, max_num_results_query=max_num_results_query)
        # add results from a more general search based on the service name (not matching the exact version)
        cve_results += query_cve_database(name, cvssV3Severity=cvssV3Severity, max_num_results_query=max_num_results_query)
        if cve_results:
                services_context[name] = cve_results
    return services_context