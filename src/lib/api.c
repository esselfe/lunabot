#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <json.h>
#include <curl/curl.h>

#include "lunabot.h"
#include "liblunabot.h"

// Null-safe wrapper for json_object_object_get_ex()
static struct json_object *JsonGet(struct json_object *obj, const char *key) {
	struct json_object *val = NULL;
	if (obj != NULL && json_object_is_type(obj, json_type_object)) {
		json_object_object_get_ex(obj, key, &val);
	}
	return val;
}

static size_t CurlWriteCallback(void *contents, size_t size, size_t nmemb,
  void *userp) {
	size_t realsize = size * nmemb;
	struct CurlBuffer *buf = (struct CurlBuffer *)userp;

	char *ptr = realloc(buf->data, buf->size + realsize + 1);
	if (ptr == NULL) {
		Log(LOCAL, "CurlWriteCallback: realloc failed");
		return 0;
	}

	buf->data = ptr;
	memcpy(&(buf->data[buf->size]), contents, realsize);
	buf->size += realsize;
	buf->data[buf->size] = '\0';

	return realsize;
}

// Fetch a URL from the GitHub API. Returns parsed JSON or NULL on failure.
// Caller must call json_object_put() on the returned object.
struct json_object *FetchGithubApi(const char *url) {
	CURL *curl = curl_easy_init();
	if (curl == NULL) {
		Log(LOCAL, "FetchGithubApi: curl_easy_init failed");
		return NULL;
	}

	struct CurlBuffer response = { .data = malloc(1), .size = 0 };
	if (response.data == NULL) {
		Log(LOCAL, "FetchGithubApi: malloc failed");
		curl_easy_cleanup(curl);
		return NULL;
	}
	response.data[0] = '\0';

	curl_easy_setopt(curl, CURLOPT_URL, url);
	curl_easy_setopt(curl, CURLOPT_USERAGENT, "lunabot");
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, CurlWriteCallback);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&response);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);

	CURLcode res = curl_easy_perform(curl);
	if (res != CURLE_OK) {
		char errbuf[BUFFER_SIZE];
		snprintf(errbuf, sizeof(errbuf),
			"FetchGithubApi: curl error for %s: %s",
			url, curl_easy_strerror(res));
		Log(LOCAL, errbuf);
		free(response.data);
		curl_easy_cleanup(curl);
		return NULL;
	}

	curl_easy_cleanup(curl);

	enum json_tokener_error jerr = json_tokener_success;
	struct json_object *root = json_tokener_parse_verbose(response.data, &jerr);
	free(response.data);

	if (!root) {
		char errbuf[BUFFER_SIZE];
		snprintf(errbuf, sizeof(errbuf),
			"FetchGithubApi: JSON parse error: %s",
			json_tokener_error_desc(jerr));
		Log(LOCAL, errbuf);
		return NULL;
	}

	return root;
}

char *FetchPullRequestTitle(const char *repo_full_name, int pr_number) {
	char url[BUFFER_SIZE];
	snprintf(url, sizeof(url),
		"https://api.github.com/repos/%s/pulls/%d",
		repo_full_name, pr_number);

	struct json_object *root = FetchGithubApi(url);
	if (!root)
		return NULL;

	struct json_object *title = JsonGet(root, "title");
	if (title == NULL || !json_object_is_type(title, json_type_string)) {
		Log(LOCAL, "FetchPullRequestTitle: no title (type 'string') field in response");
		json_object_put(root);
		return NULL;
	}

	char *title_text = SanitizeMessage(root, title);
	json_object_put(root);

	return title_text;
}

// Look up PR number and title by commit SHA using the GitHub API.
// Tries GET /repos/{owner}/{repo}/commits/{sha}/pulls first, then
// falls back to the search API (needed for fork PRs where the
// commits endpoint returns an empty array).
// Sets *out_number and *out_title on success. Caller must free *out_title.
// Returns 0 on success, 1 on failure.
int FetchPullRequestBySha(const char *repo_full_name,
  const char *head_sha, int *out_number, char **out_title) {
	char url[BUFFER_SIZE];
	struct json_object *root = NULL;
	struct json_object *pr = NULL;

	// Try commits/{sha}/pulls first (works for non-fork PRs)
	snprintf(url, sizeof(url),
		"https://api.github.com/repos/%s/commits/%s/pulls",
		repo_full_name, head_sha);

	root = FetchGithubApi(url);
	if (root && json_object_is_type(root, json_type_array) &&
	  json_object_array_length(root) > 0) {
		size_t arrlen = json_object_array_length(root);
		// Find first PR whose base repo matches (skip fork PRs)
		for (size_t i = 0; i < arrlen; i++) {
			struct json_object *candidate = json_object_array_get_idx(root, i);
			struct json_object *base = JsonGet(candidate, "base");
			struct json_object *base_repo = JsonGet(base, "repo");
			struct json_object *base_fn = JsonGet(base_repo, "full_name");
			if (base_fn != NULL &&
			  json_object_is_type(base_fn, json_type_string) &&
			  strcmp(json_object_get_string(base_fn), repo_full_name) == 0) {
				pr = candidate;
				break;
			}
		}
	}

	if (pr == NULL) {
		if (root)
			json_object_put(root);

		// Fallback: search API (needed for fork PRs)
		snprintf(url, sizeof(url),
			"https://api.github.com/search/issues"
			"?q=repo:%s+type:pr+SHA:%s",
			repo_full_name, head_sha);

		root = FetchGithubApi(url);
		if (!root)
			return 1;

		struct json_object *items = JsonGet(root, "items");
		if (items == NULL || !json_object_is_type(items, json_type_array) ||
		  json_object_array_length(items) == 0) {
			Log(LOCAL, "FetchPullRequestBySha: no PRs found for SHA");
			json_object_put(root);
			return 1;
		}
		pr = json_object_array_get_idx(items, 0);
	}

	struct json_object *number = JsonGet(pr, "number");
	struct json_object *title = JsonGet(pr, "title");

	if (number == NULL || !json_object_is_type(number, json_type_int)) {
		json_object_put(root);
		return 1;
	}

	*out_number = json_object_get_int(number);
	*out_title = NULL;

	if (title != NULL && json_object_is_type(title, json_type_string))
		*out_title = SanitizeMessage(root, title);

	json_object_put(root);
	return 0;
}
