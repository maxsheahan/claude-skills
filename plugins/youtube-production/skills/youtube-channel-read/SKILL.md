---
name: youtube-channel-read
description: "Read a YouTube channel in YouTube Studio, without changing anything, and explain in plain language why its videos got the exposure they did. Use for 'why did this video get shown more', 'why did this one flop', a channel review, or a 48-hour or 7-day read after publishing. Needs a browser signed into Studio with access to the channel."
---

# YouTube channel read

A pass through YouTube Studio that changes nothing and turns the numbers into a plain-language answer with a decision attached.

## Rules

- Read only. Never edit, upload, publish, schedule or change a setting in Studio. Close the tab when done.
- Get the channel ID from the user or their notes, then confirm the channel name at the top of Studio before reading anything. A person with access to several channels can land on the wrong one.
- Video IDs are case-sensitive and easy to misread (a lowercase l and a capital I look alike). Copy them from Studio or the user's notes; never retype one from a PDF or a screenshot.
- Say the n behind every number. Under a few hundred views, a number is a direction, not proof.
- Never read a high click-through rate on its own. Read it next to impressions and the traffic source, because a warm audience (a group chat, LinkedIn followers, a community the creator belongs to) clicks far more than strangers.

## Steps

1. **Channel table.** Open Analytics, then Advanced mode, with dimension VIDEO and these metrics over the lifetime of the channel: views, impressions, impressions click-through rate, average view duration, subscribers. The URL pattern, with `<CHANNEL_ID>` filled in:

   ```
   https://studio.youtube.com/channel/<CHANNEL_ID>/analytics/tab-content/period-lifetime/explore?entity_type=CHANNEL&entity_id=<CHANNEL_ID>&time_period=lifetime&explore_type=TABLE_AND_CHART&metrics_computation_type=DELTA&metric=VIDEO_THUMBNAIL_IMPRESSIONS&granularity=DAY&t_metrics=EXTERNAL_VIEWS&t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS&t_metrics=VIDEO_THUMBNAIL_IMPRESSIONS_VTR&t_metrics=AVERAGE_WATCH_TIME&t_metrics=SUBSCRIBERS_NET_CHANGE&v_metrics=VIDEO_THUMBNAIL_IMPRESSIONS&dimension=VIDEO&o_column=VIDEO_THUMBNAIL_IMPRESSIONS&o_direction=ANALYTICS_ORDER_DIRECTION_DESC
   ```

   Screenshot the daily impressions chart. Its spikes show when YouTube tested a video with a wider audience, and how big each test was.
2. **Each video in question.** Open its Reach tab (`studio.youtube.com/video/<VIDEO_ID>/analytics/tab-reach_viewers/period-lifetime`) and record: impressions, click-through rate, views, unique viewers, traffic sources, external sites, the videos suggesting it, search terms, and the share of impressions that came from YouTube recommending it.
3. **Retention questions.** Open the Engagement tab: the share still watching at 0:30 and 2:00, and each spike and dip with what was on screen at that moment.
4. **Write the read** to `reviews/<topic>-read-<YYYY-MM-DD>.md` in the user's project folder: the tables first, then the n and the caveats.

## The answer to the user

Plain prose, not a data dump. For each claim, give the claim, the number that supports it, and why that number supports it. Argue the other explanation before settling on one. End with what it means for the next video and one concrete thing to do or watch. Say which numbers to re-read at 48 hours and at 7 days.

## Patterns worth checking

These showed up on the channel this skill was built on. Check whether they hold before leaning on them.

- **Cold tests.** YouTube sometimes shows a video to a large audience that has never seen the channel, often next to unrelated videos, then shuts the test off within a week if the click-through stays low (well under 1%). A big spike followed by silence usually means a test was run and lost, not that the video broke.
- **Warm audiences flatter.** Videos with 3 to 4% click-through were mostly shown to people who already knew the channel. That rate says the audience is loyal, not that the packaging would win with strangers.
