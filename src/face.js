// ALB-5194 三张刷脸页共用的一份:刷完怎么办(他 12-15 13:55「那你这个东西它不能做成一整套嘛？我们以前生产上是好的…代码抄他的」)。
// 谁用:k.html、show.html 用 <script src="face.js"> 引(webserver 从 boxpage 直接给);新开盒页 page.mjs import 它、打包时并进 page.js。
// 照以前那张开锁页(miniapp/k.js)的做法:刷成 ✓「刷好了」+ 回 Telegram 键;没成写一句、键该留就留;到头了的屏没有空着的(他 12-15 13:54 点进去「什么都没有，就直接只有一个按钮」)。
// 他后来点名改的三样:刷成只一句(12-14 21:06);助手那头收到信的没成页上不说没成(21:07「没成也不是这个页面上显示啊」),只指一句助手在聊天里说(23:39);回 Telegram 直接回那台聊天(12-15 10:48)。
// 以后改「刷完怎么办」只改这里。开值、验脸、付款谁批都不在这里。
(function () {
  "use strict";
  var W = {
    zh: {
      back: "回到 Telegram", ok: "刷好了", adminOpened: "总管已打开",
      gone: "这件已经不在等了，要的话跟助理再说一声。", expired: "这一页过期了，回 Telegram 重新点一下。",
      used: "这一页可以关掉了。",   // 网址后半截没了(旧标签重新载入):认不出是哪件、刷没刷过,只写两种都对的话(他 12-15 17:33)
      half: "刷到一半停了，再点一下就行。", badSig: "这把钥匙对不上，再点一下试试。",
      down: "安全盒这会儿没接上，稍等一下再点一次。", payDown: "这会儿没连上，稍等一下再点一次。", busy: "点得有点多，等一分钟再点。",
      noKey: "安全盒还没有能用的钥匙，在聊天里说一声「设置安全盒」。",
      noPasskey: "这个浏览器用不了刷脸。点右上角，改用 Safari 打开这一页。",
      told: "助手在聊天里跟你说。", cancelled: "取消了，这笔不会付。", retry: "🔓 再点一下",
      failed: "没成，回 Telegram 重新点一下。"
    },
    en: {
      back: "Back to Telegram", ok: "Done", adminOpened: "Opened by the admin",
      gone: "This isn't waiting any more. If you still need it, just tell your assistant.", expired: "This page has expired. Go back to Telegram and tap the button again.",
      used: "You can close this page.",
      half: "That stopped halfway. Just tap again.", badSig: "That key didn't match. Tap again.",
      down: "Safe Box isn't reachable right now. Wait a moment and tap again.", payDown: "Can't connect right now. Wait a moment and tap again.", busy: "Too many taps. Wait a minute and try again.",
      noKey: "Your Safe Box has no key yet. Say \"set up Safe Box\" in the chat.",
      noPasskey: "This browser can't use Face ID here. Tap the menu and open this page in Safari.",
      told: "Your assistant will tell you in the chat.", cancelled: "Cancelled. This won't be paid.", retry: "🔓 Try again",
      failed: "That didn't work. Go back to Telegram and tap again."
    }
  };
  // 回包的 why → 写哪一句。again:键留着再点(单还在);没列的 ⇒ failed + 回键
  var WHY = {
    vault_down: ["down", 1], vault_backend_down: ["down", 1], vault_backend_error: ["down", 1], box_off: ["down", 1],
    rate_limited: ["busy", 1], challenge_expired: ["half", 1], bad_signature: ["badSig", 1], no_such_order: ["half", 1],
    box_binding: ["half", 1], box_missing: ["half", 1], need_key: ["half", 1],       // 同一张开了两个页、刷的是先开的那个:这一单的料换过了,重来就拿新的一份
    no_such_request: ["gone"], no_such_link: ["gone"], no_such_ticket: ["expired"],
    no_live_key: ["noKey"], no_box_person: ["noKey"],
    no_common_key: ["told"], box_refused: ["told"], cancelled: ["cancelled"]   // 前两样助手那头当场收到信,原因由它说
  };
  var $ = function (id) { return document.getElementById(id); };
  var put = function (id, t) { var e = $(id); if (e) e.textContent = t || ""; };
  var hide = function (id, on) { var e = $(id); if (e) e.hidden = on; };
  var lang = "zh", pay = false;
  function w(k) { return W[lang][pay && k === "down" ? "payDown" : k] || ""; }
  function stop(ok, line) {
    hide("go", true); hide("cancel", true); hide("bar", true);
    $("note").classList.toggle("head", !!ok);
    put("note", ok ? w("ok") + (line ? "\n" + line : "") : (line || "")); put("back", w("back"));
    if ($("back").getAttribute("href") === "tg://") {   // 这一页早先安全盒核过回哪台(旧标签重新载入、网址后半截没了):照那台回,不弹「在 Telegram 中打开?」
      var kept = ""; try { kept = sessionStorage.getItem("vaultBack") || ""; } catch (e) {}
      if (/^[A-Za-z0-9_]{3,40}$/.test(kept)) $("back").href = "https://t.me/" + kept;
    }
    $("back").onclick = function () { setTimeout(function () { window.close(); }, 300); };   // 点了就把这页关掉(旧页一直这样):见 bot 那句
    if (window.scrollTo) window.scrollTo(0, 0);
  }
  var Face = {
    use: function (l, isPay) { if (l !== undefined) lang = l === "en" ? "en" : "zh"; if (isPay !== undefined) pay = !!isPay; },
    w: w, knows: function (why) { return !!WHY[why]; },
    // 回哪台:只认安全盒核过自家名单才回的那一格;没有就照旧 tg://。点了就把这页关掉(旧页一直这样):下一次刷是新开的一页,
    // Safari 里同一页反复用,点 https://t.me 也会弹「要不要打开」(苹果论坛 808071)
    bot: function (r) {
      if (r && /^[A-Za-z0-9_]{3,40}$/.test(r.bot || "")) {
        $("back").href = "https://t.me/" + r.bot;
        try { sessionStorage.setItem("vaultBack", r.bot); } catch (e) {}   // 安全盒核过的台记在这一页:旧标签重新载入那屏不问安全盒,照它回(第 17 格)
      }
    },
    ok: function (line) { stop(true, line); },                 // 刷好了;line 只放要他本人知道的那一句(总管开过哪几样、iCloud 同步)
    // 刷好了自己回聊天,不用再点那颗键(他 01-02 11:48;同日 12:05 他手机上试过:新开的一页自己跳 t.me 不弹「要不要打开」)。
    // 哪一屏跳由页叫,只在没有别的要他看时叫。只有 iPhone 的 Safari 真试过(网址串里带 Version/;iPhone 上的 Chrome 不带),别的照旧点键;tg:// 会弹,不跳;他已经切走了不跳。没跳成键还在。
    // 切走以后才关这页(点键那条是 300 毫秒关):跳到切走约 1 秒,先关就跳不成
    home: function () {
      var to = $("back").getAttribute("href") || "";
      if (!/iPhone.*Version\//.test(navigator.userAgent || "") || to.indexOf("https://t.me/") !== 0 || document.hidden) return;
      document.addEventListener("visibilitychange", function () { if (document.hidden) setTimeout(function () { window.close(); }, 50); });
      location.href = to;
    },
    no: function (line) { stop(false, line || w("failed")); },   // 到头了没成:总有一句
    again: function (retry, line) {                            // 键还在,再点一下:取消 / 没弹出来不写字,别的写那一句
      hide("bar", true); hide("go", false); $("go").onclick = retry; put("note", line || ""); put("back", "");
      if (!$("go").textContent) put("go", w("retry"));        // 一进门就没接上:刷脸键还没写字
    },
    // 没成一律走这里。r = 安全盒的回包;retry = 再来一次(没有就不留键);line = 这张页自己才知道的那一句(比如没权限看谁的哪一样)
    fail: function (r, retry, line) {
      var why = String((r && r.why) || "");
      var h = WHY[why] || ["failed"];
      if (h[1] && retry) return Face.again(retry, line || w(h[0]));
      stop(false, line || w(h[0]));
    }
  };
  window.Face = Face;
})();
