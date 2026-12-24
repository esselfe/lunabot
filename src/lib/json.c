#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <json.h>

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

static int JsonIsObject(struct json_object *obj) {
	return obj != NULL && json_object_is_type(obj, json_type_object);
}

static int JsonIsString(struct json_object *obj) {
	return obj != NULL && json_object_is_type(obj, json_type_string);
}

static int JsonIsArray(struct json_object *obj) {
	return obj != NULL && json_object_is_type(obj, json_type_array);
}

static int JsonIsInt(struct json_object *obj) {
	return obj != NULL && json_object_is_type(obj, json_type_int);
}

static int JsonIsTrue(struct json_object *obj) {
	return obj != NULL &&
		json_object_is_type(obj, json_type_boolean) &&
		json_object_get_boolean(obj);
}

// Check whether a label event should be skipped based on config flags
// and repository name. Returns 1 to skip, 0 to process.
static int ShouldSkipLabelEvent(struct json_object *root) {
	if (libglobals->ignore_labels)
		return 1;

	if (libglobals->only_core_labels) {
		struct json_object *repo = JsonGet(root, "repository");
		struct json_object *repo_name = JsonIsObject(repo) ?
			JsonGet(repo, "name") : NULL;
		if (JsonIsString(repo_name) &&
		  strcmp(json_object_get_string(repo_name), "moonbase-core") != 0)
			return 1;
	}

	return 0;
}

void ParseJsonData(char *json_data) {
	if (libglobals->debug)
		fprintf(stderr, "ParseJsonData() started\n");

	char buffer[BUFFER_SIZE];
	enum json_tokener_error jerr = json_tokener_success;
	struct json_object *root = json_tokener_parse_verbose(json_data, &jerr);

	if (!root) {
		snprintf(buffer, sizeof(buffer), "JSON parsing error: %s",
			json_tokener_error_desc(jerr));
		Log(LOCAL, buffer);
		return;
	}

	// Process CI build statuses
	struct json_object *context = JsonGet(root, "context");
	if (JsonIsString(context)) {
		if (strcmp(json_object_get_string(context), libglobals->context_name) != 0) {
			json_object_put(root);
			return;
		}

		struct json_object *status = JsonGet(root, "state");
		if (!JsonIsString(status)) {
			json_object_put(root);
			return;
		}
		struct json_object *target_url = JsonGet(root, "target_url");
		// Wait for the second event, the first one doesn't have target_url set
		if (JsonIsString(target_url) && strlen(json_object_get_string(target_url)) == 0) {
			json_object_put(root);
			return;
		}
		struct json_object *commit_outer = JsonGet(root, "commit");
		if (!JsonIsObject(commit_outer)) {
			json_object_put(root);
			return;
		}
		struct json_object *commit_inner = JsonGet(commit_outer, "commit");
		if (!JsonIsObject(commit_inner)) {
			json_object_put(root);
			return;
		}
		struct json_object *msg = JsonGet(commit_inner, "message");
		if (!JsonIsString(msg)) {
			json_object_put(root);
			return;
		}
		char *msg_text = SanitizeMessage(root, msg);
		char *msg_text_limited = malloc(128);
		if (msg_text_limited == NULL) {
			sprintf(buffer, "JSON parsing error: malloc() returned NULL!");
			Log(LOCAL, buffer);
			free(msg_text);
			json_object_put(root);
			return;
		}
		snprintf(msg_text_limited, 128, "%s", msg_text);

		char *color = YELLOW;
		char *status_str = strdup(json_object_get_string(status));
		if (strcmp(status_str, "pending") == 0) {
			// Reduce message volume and skip those
			if (libglobals->ignore_pending) {
				free(msg_text);
				free(msg_text_limited);
				free(status_str);
				json_object_put(root);
				return;
			}
			*status_str = 'P';
			color = YELLOW;
		}
		else if (strcmp(status_str, "success") == 0) {
			*status_str = 'S';
			color = GREEN;
		}
		else if (strcmp(status_str, "failure") == 0 ||
			 strcmp(status_str, "error") == 0) {
			snprintf(buffer, sizeof(buffer),
				"[%sFailed%s]:    '%s' %s",
				RED, NORMAL,
				msg_text_limited,
				JsonIsString(target_url) ? json_object_get_string(target_url) : "");
			SendIrcMessage(buffer);
			free(msg_text);
			free(msg_text_limited);
			free(status_str);

			json_object_put(root);
			return;
		}

		snprintf(buffer, sizeof(buffer),
			"[%s%s%s]:   '%s' %s",
			color, status_str, NORMAL,
			msg_text_limited,
			JsonIsString(target_url) ? json_object_get_string(target_url) : "");
		SendIrcMessage(buffer);

		free(msg_text);
		free(msg_text_limited);
		free(status_str);
		json_object_put(root);
		return;
	}

	// Process PR ops
	struct json_object *action = JsonGet(root, "action");
	struct json_object *pr = JsonGet(root, "pull_request");
	if (JsonIsString(action) && JsonIsObject(pr)) {
		const char *action_str = json_object_get_string(action);

		if (strcmp(action_str, "labeled") == 0) {
			if (ShouldSkipLabelEvent(root)) {
				json_object_put(root);
				return;
			}

			struct json_object *sender = JsonGet(root, "sender");
			if (!JsonIsObject(sender)) {
				json_object_put(root);
				return;
			}
			struct json_object *username = JsonGet(sender, "login");
			struct json_object *title = JsonGet(pr, "title");
			if (!JsonIsString(title)) {
				json_object_put(root);
				return;
			}
			char *title_text = SanitizeMessage(root, title);

			struct json_object *url = JsonGet(pr, "html_url");
			struct json_object *label = JsonGet(root, "label");
			struct json_object *label_name = JsonGet(label, "name");
			snprintf(buffer, sizeof(buffer),
				"[%sLabels%s]:    %s added the '%s' label to '%s' - %s",
				LIGHT_GREEN, NORMAL,
				JsonIsString(username) ? json_object_get_string(username) : "(unknown)",
				JsonIsString(label_name) ? json_object_get_string(label_name) : "(unknown)",
				title_text,
				JsonIsString(url) ? json_object_get_string(url) : "");
			SendIrcMessage(buffer);
			free(title_text);
			json_object_put(root);
			return;
		}
		else if (strcmp(action_str, "unlabeled") == 0) {
			if (ShouldSkipLabelEvent(root)) {
				json_object_put(root);
				return;
			}

			struct json_object *sender = JsonGet(root, "sender");
			if (!JsonIsObject(sender)) {
				json_object_put(root);
				return;
			}
			struct json_object *username = JsonGet(sender, "login");
			struct json_object *title = JsonGet(pr, "title");
			if (!JsonIsString(title)) {
				json_object_put(root);
				return;
			}
			char *title_text = SanitizeMessage(root, title);

			struct json_object *url = JsonGet(pr, "html_url");
			struct json_object *label = JsonGet(root, "label");
			struct json_object *label_name = JsonGet(label, "name");
			snprintf(buffer, sizeof(buffer),
				"[%sLabels%s]:    %s removed the '%s' label to '%s' - %s",
				LIGHT_GREEN, NORMAL,
				JsonIsString(username) ? json_object_get_string(username) : "(unknown)",
				JsonIsString(label_name) ? json_object_get_string(label_name) : "(unknown)",
				title_text,
				JsonIsString(url) ? json_object_get_string(url) : "");
			SendIrcMessage(buffer);
			free(title_text);
			json_object_put(root);
			return;
		}
		else if (strcmp(action_str, "opened") == 0) {
			struct json_object *title = JsonGet(pr, "title");
			if (!JsonIsString(title)) {
				json_object_put(root);
				return;
			}
			char *title_text = SanitizeMessage(root, title);

			struct json_object *user = JsonGet(JsonGet(pr, "user"), "login");
			struct json_object *url = JsonGet(pr, "html_url");

			if (JsonIsString(title) && JsonIsString(user) && JsonIsString(url)) {
				snprintf(buffer, sizeof(buffer),
					"[%sNew PR%s]:    '%s' from %s - %s",
					GREEN, NORMAL,
					title_text,
					json_object_get_string(user),
					json_object_get_string(url));
				SendIrcMessage(buffer);
			}
			free(title_text);
			json_object_put(root);
			return;
		}
		else if (strcmp(action_str, "closed") == 0) {
			struct json_object *title = JsonGet(pr, "title");
			if (!JsonIsString(title)) {
				json_object_put(root);
				return;
			}
			char *title_text = SanitizeMessage(root, title);

			struct json_object *user = JsonGet(JsonGet(pr, "user"), "login");
			struct json_object *url = JsonGet(pr, "html_url");
			struct json_object *is_merged = JsonGet(pr, "merged");
			if (JsonIsTrue(is_merged)) {
				if (JsonIsString(title) && JsonIsString(user) && JsonIsString(url)) {
					snprintf(buffer, sizeof(buffer),
						"[%sMerged PR%s]: '%s' from %s - %s",
						CYAN, NORMAL,
						title_text,
						json_object_get_string(user),
						json_object_get_string(url));
					SendIrcMessage(buffer);
				}
			}
			else {
				if (JsonIsString(title) && JsonIsString(user) && JsonIsString(url)) {
					snprintf(buffer, sizeof(buffer),
						"[%sClosed PR%s]: '%s' from %s - %s",
						RED, NORMAL,
						title_text,
						json_object_get_string(user),
						json_object_get_string(url));
					SendIrcMessage(buffer);
				}
			}
			free(title_text);
			json_object_put(root);
			return;
		}
	}

	// Process check runs
	struct json_object *check = JsonGet(root, "check_run");
	if (JsonIsObject(check)) {
		struct json_object *name = JsonGet(check, "name");
		if (!JsonIsString(name)) {
			json_object_put(root);
			return;
		}

		// Only handle "lint" check runs
		if (strcmp(json_object_get_string(name), "lint") != 0) {
			json_object_put(root);
			return;
		}

		struct json_object *check_status = JsonGet(check, "status");
		if (!JsonIsString(check_status) ||
		  strcmp(json_object_get_string(check_status), "completed") != 0) {
			json_object_put(root);
			return;
		}

		struct json_object *check_conclusion = JsonGet(check, "conclusion");
		if (!JsonIsString(check_conclusion)) {
			json_object_put(root);
			return;
		}

		const char *conclusion = json_object_get_string(check_conclusion);
		struct json_object *html_url = JsonGet(check, "html_url");

		// Get repo full name from repository.full_name
		const char *repo_full_name = NULL;
		struct json_object *repo = JsonGet(root, "repository");
		if (JsonIsObject(repo)) {
			struct json_object *fn = JsonGet(repo, "full_name");
			if (JsonIsString(fn))
				repo_full_name = json_object_get_string(fn);
		}

		// Extract PR number from check_run.pull_requests[0].number,
		// but only if the PR's base repo matches the event's repository.
		// GitHub includes fork PRs in this array (e.g. a fork's sync PR
		// tracking upstream master), which produces false associations.
		int pr_number = 0;
		struct json_object *prs = JsonGet(check, "pull_requests");
		if (JsonIsArray(prs) && json_object_array_length(prs) > 0) {
			struct json_object *pr_obj = json_object_array_get_idx(prs, 0);
			struct json_object *pr_base = JsonGet(pr_obj, "base");
			struct json_object *pr_base_repo = JsonIsObject(pr_base) ?
				JsonGet(pr_base, "repo") : NULL;
			struct json_object *pr_base_repo_id = JsonIsObject(pr_base_repo) ?
				JsonGet(pr_base_repo, "id") : NULL;
			struct json_object *event_repo_id = JsonIsObject(repo) ?
				JsonGet(repo, "id") : NULL;

			if (JsonIsInt(pr_base_repo_id) &&
			  JsonIsInt(event_repo_id) &&
			  json_object_get_int64(pr_base_repo_id) ==
			  json_object_get_int64(event_repo_id)) {
				struct json_object *pr_num = JsonGet(pr_obj, "number");
				if (JsonIsInt(pr_num))
					pr_number = json_object_get_int(pr_num);
			}
		}

		// Fetch PR title from GitHub API (may return NULL)
		char *pr_title = NULL;

		// If pull_requests[] is empty (common with fork PRs),
		// look up the PR by commit SHA via the GitHub API
		if (pr_number == 0 && repo_full_name != NULL) {
			struct json_object *head_sha = JsonGet(check, "head_sha");
			if (JsonIsString(head_sha)) {
				FetchPullRequestBySha(repo_full_name,
					json_object_get_string(head_sha),
					&pr_number, &pr_title);
			}
		}

		if (pr_number > 0 && pr_title == NULL && repo_full_name != NULL)
			pr_title = FetchPullRequestTitle(repo_full_name, pr_number);

		if (strcmp(conclusion, "failure") == 0) {
			if (pr_number > 0 && repo_full_name != NULL) {
				snprintf(buffer, sizeof(buffer),
					"[%sChecks%s]:    lint failed for PR #%d '%s' - "
					"https://github.com/%s/pull/%d | %s",
					RED, NORMAL,
					pr_number,
					pr_title ? pr_title : "(unknown)",
					repo_full_name, pr_number,
					JsonIsString(html_url) ?
						json_object_get_string(html_url) : "");
			} else {
				snprintf(buffer, sizeof(buffer),
					"[%sChecks%s]:    lint failed - %s",
					RED, NORMAL,
					JsonIsString(html_url) ?
						json_object_get_string(html_url) : "");
			}
			SendIrcMessage(buffer);
		}
		else if (strcmp(conclusion, "success") == 0) {
			if (pr_number > 0 && repo_full_name != NULL) {
				snprintf(buffer, sizeof(buffer),
					"[%sChecks%s]:    lint passed for PR #%d '%s' - "
					"https://github.com/%s/pull/%d",
					GREEN, NORMAL,
					pr_number,
					pr_title ? pr_title : "(unknown)",
					repo_full_name, pr_number);
			} else {
				snprintf(buffer, sizeof(buffer),
					"[%sChecks%s]:    lint passed",
					GREEN, NORMAL);
			}
			SendIrcMessage(buffer);
		}

		free(pr_title);
		json_object_put(root);
		return;
	}

	// Process push commits
	struct json_object *ref = JsonGet(root, "refs");
	struct json_object *commits = JsonGet(root, "commits");
	if (JsonIsString(ref) && JsonIsArray(commits)) {
		if (libglobals->ignore_commits) {
			json_object_put(root);
			return;
		}

		if (strcmp(json_object_get_string(ref), "refs/head/master") != 0) {
			json_object_put(root);
			return;
		}

		size_t arrlen = json_object_array_length(commits);
		for (size_t cnt = 0; cnt < arrlen; cnt++) {
			struct json_object *arrobj = json_object_array_get_idx(commits, cnt);
			struct json_object *committer = JsonGet(arrobj, "committer");
			struct json_object *username = JsonIsObject(committer) ?
				JsonGet(committer, "username") : NULL;
			struct json_object *msg = JsonGet(arrobj, "message");
			struct json_object *url = JsonGet(arrobj, "url");

			if (JsonIsString(username) && JsonIsString(msg) && JsonIsString(url)) {
				char *msg_text = SanitizeMessage(root, msg);

				snprintf(buffer, sizeof(buffer),
					"[%sCommits%s]:   '%s' from %s - %s",
					CYAN, NORMAL,
					msg_text,
					json_object_get_string(username),
					json_object_get_string(url));
				SendIrcMessage(buffer);

				free(msg_text);
				json_object_put(root);
				return;
			}
		}
	}

	Log(LOCAL, "Got webhook data without a conditional branch for it!");

	json_object_put(root);
}

void ReplayJsonPayload(char *filename) {
	FILE *fp = fopen(filename, "r");
	if (fp == NULL) {
		char buffer_tmp[1024];
		sprintf(buffer_tmp, "ReplayJsonPayload() error: cannot open '%s': %s",
			filename, strerror(errno));
		Log(LOCAL, buffer_tmp);
		return;
	}

	fseek(fp, 0, SEEK_END);
	unsigned long filesize = ftell(fp);
	fseek(fp, 0, SEEK_SET);

	char *payload = malloc(filesize + 1);
	if (payload == NULL) {
		Log(LOCAL, "ReplayJsonPayload() error: cannot allocate memory!");
		fclose(fp);
		return;
	}
	memset(payload, 0, filesize + 1);

	int ret = fread(payload, filesize, 1, fp);
	if (ret > 0)
		ParseJsonData(payload);

	free(payload);
	fclose(fp);
}
