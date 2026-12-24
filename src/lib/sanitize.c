#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <json.h>

char *SanitizeMessage(struct json_object *root, struct json_object *msg) {
	int msg_text_len = json_object_get_string_len(msg);
	if (msg_text_len < 1) {
		char *str = malloc(7);
		if (str == NULL) {
			fprintf(stderr, "SanitizeMessage() error: malloc() failed!\n");
			exit(ENOMEM);
			return NULL;
		}
		sprintf(str, "(null)");
		return str;
	}

	char *msg_text = malloc((size_t)msg_text_len + 1);
	if (msg_text == NULL) {
		fprintf(stderr, "SanitizeMessage() error: malloc() failed!\n");
		exit(ENOMEM);
		return NULL;
	}
	memset(msg_text, 0, (size_t)msg_text_len + 1);

	const char *msg_text_orig = json_object_get_string(msg);
	const char *c = msg_text_orig;
	unsigned int msg_cnt = 0;
	while (*c != '\0') {
		if (*c == '\n' || *c == '\r' || *c == '\a' || *c == '\033'
		  || *c == '$' || *c == '\\')
			msg_text[msg_cnt] = ' ';
		else
			msg_text[msg_cnt] = msg_text_orig[msg_cnt];

		++c;
		++msg_cnt;
	}

	return msg_text;
}
