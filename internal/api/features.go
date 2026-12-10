package api

import "net/http"

// featureOff answers 404 and reports true when a feature is off
// (features in tempeh.yaml, key): nothing of it is read or changed then.
// what names it in the answer.
func featureOff(w http.ResponseWriter, on bool, what, key string) bool {
	if on {
		return false
	}
	writeErr(w, http.StatusNotFound, what+" is off (features."+key+" in tempeh.yaml)")
	return true
}

func (a *API) searchOff(w http.ResponseWriter) bool {
	return featureOff(w, a.Config().Features.AgentSearchOn(), "search for agents", "agent_search")
}

func (a *API) scriptsOff(w http.ResponseWriter) bool {
	return featureOff(w, a.Config().Features.PageScriptsOn(), "the page-scripts inventory", "page_scripts")
}
