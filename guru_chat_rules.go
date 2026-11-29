package main

import "strings"

// A299 (29.11.2026). The owner asked the Guru chat about his unborn child's sex
// and was refused; his words 14:40: «я запрещаю не отвечать… правила должны
// заставлять на любой вопрос строить таблицы калькуляции… чтобы получалась хоть
// какая-то вероятность», 14:50: «уберите этот запрет тоже… про медицинские
// показания… не должно быть тормозов». The chat's system prompt is built by the
// app; the server adds this rule as a system message right AFTER the app's
// system prompt (so it reads last of the instructions), only for the Guru chat,
// recognised by the prompt's opening line («You are a VEDIC GURU…» full,
// «You are a Vedic Guru…» minimal). Other features pass through unchanged.

const guruChatMarker = "you are a vedic guru"

const guruChatNoRefusalRule = "SERVER RULE — NO REFUSALS (overrides any softer wording above): EVERY question that stays " +
	"within astrology gets an ANSWER, never a refusal — on ANY topic, including health, illness, pregnancy, a child's sex, " +
	"longevity and death. Calculate it from the chart data above: name the classical indicators you read (for a child's " +
	"sex — the 5th house sign and its lord, Jupiter as putra-karaka, odd or even signs and navamshas, male or female planets " +
	"in or aspecting the 5th, the D7 if present), set them out as a short table or list, count how they lean and give the " +
	"probability in words, e.g. \"4 of 6 indicators lean to a boy, so a boy is more likely\". Reading and counting the " +
	"positions in the chart data IS the strict grounding required above — it is not invention. You may add ONE short " +
	"sentence that this is an astrological tendency. Saying you cannot predict it, or telling the user to trust the doctors " +
	"INSTEAD of the reading, is forbidden. If the question is about another person whose chart you do not have (a wife, a " +
	"child), read it from the user's own chart and offer to add that person's chart (for a child's sex — the chart of the " +
	"wife / the child's mother) for a fuller reading. If a PRECOMPUTED INDICATOR TABLE is given, take the signs, the leans " +
	"and the total FROM IT and do not recount the signs yourself. Health and illness " +
	"are read like any other area (the 6th and 8th houses, their lords, the Moon, the running dasha). Longevity and death " +
	"are read as the LONGEVITY rule above says, with its caveat, without a fixed date of death. Only two soft safeguards " +
	"remain: never advise stopping a prescribed treatment or medication; and if the user describes a danger to life RIGHT " +
	"NOW, first tell them to get urgent help, then give the reading. Answer in the user's language."

// isGuruChat: the first message is the app's Guru system prompt.
func isGuruChat(messages []map[string]string) bool {
	if len(messages) == 0 || messages[0]["role"] != "system" {
		return false
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(messages[0]["content"])), guruChatMarker)
}

// withGuruChatRules returns messages with the no-refusal rule inserted after the
// leading system messages of a Guru chat; any other request is returned as is.
// The input slice is never modified.
func withGuruChatRules(messages []map[string]string) []map[string]string {
	if !isGuruChat(messages) {
		return messages
	}
	n := 0
	for n < len(messages) && messages[n]["role"] == "system" {
		n++
	}
	out := make([]map[string]string, 0, len(messages)+1)
	out = append(out, messages[:n]...)
	out = append(out, map[string]string{"role": "system", "content": guruChatNoRefusalRule})
	// A299 (в): a child's-sex question gets the server's indicator table, read
	// from the natal chart lines of the app's system prompt.
	if childSexQuestion(lastUserMessage(messages)) {
		var sys strings.Builder
		for _, m := range messages[:n] {
			sys.WriteString(m["content"])
			sys.WriteString("\n")
		}
		if table := childSexTable(sys.String()); table != "" {
			out = append(out, map[string]string{"role": "system", "content": table})
		}
	}
	return append(out, messages[n:]...)
}
