// ALB-5194 安全盒开盒页(稿 whole-page-plan-v8 §2.3、§2.13 锁 1–5、§9 B1/B2/M3/M4;v9 砍法第 2、6 条;块「换上」PLAN)。
//
// 一套说清:户私钥只在这页里出现,服务器只拿公钥和密文。地址 # 后面那一格定这页做哪一件:
//   #u=<请求号>  开盒(块 1/2):列出这次交哪几样 → 他点 → 刷脸(通行密钥 PRF)→ 解开他的人钥匙口令文件 → 解开这几户的户钥匙包
//               (锁 L6:口令文件里钉过这一户的户公钥,解出来的那把算出的公钥要一样;没钉一律不开)→ 每样整份解开、里层名字四格逐样比(锁 1)、
//               类 → 哪一把(锁 2)、核章(锁 ST,v9 第 6 条:章只有解得开户钥匙的页算得出)→ 全对上才整份封给这一单的一次性公钥交回。
//               服务器说「待盖章」的那几样(刚存、重封过),这一刷顺手盖好章、封回户公钥交上(盖章 = HKDF 从户私钥派生章钥 → HMAC)。
//   #e=<号>      成员登记(块「换上」):建通行密钥(带 PRF)→ 页生成人钥匙、PRF 当口令封成口令文件 → 只交公钥。
//               他换好以后同一条链接「收钥匙」:一颗键刷一下 → 服务器递她那几户的户公钥 → 没钉过的直接钉进口令文件(12-16 起不念码,
//               他 17:05「中途不会被换钥匙」、17:13「一摁它一刷一刷脸回来就结束了」);钉过的户这回不一样才写明、多点一下(锁 C5)。
//   #c=<号>      他那一屏:列每人包给哪几把 → 刷一次:生成这户两把户钥匙、包给他自己(口令文件里那把,锁 C2)和恢复码、
//               头一回生成恢复码给他抄 → 户公钥和这屏的名单钉进他的口令文件 → 交上 → 当场包给名单上的人(wrapAll)、写换好。
//               重开这张:刷一下补包上一回没包上的;补包没成才出「作废重来」(还没重封的户全作废)。
//   #s=<号>      补章那一屏(换上那天第二刷):重封好的每一样逐样解开、盖章、封回。
//   #v=<一串>    看证件(网页证件块那条路):刷脸后安全盒认出是谁才给料,页解开、比、核章,图只回给这个浏览器。
// 加解密只用 typage(age 官方 TS 库,钉 0.3.1)的公开接口 + 浏览器自带 WebAuthn / WebCrypto(HKDF、HMAC);不手拼 age 头和 STREAM。
// 安全盒递来的字一律 textContent(锁 3,另有 _headers 里的 CSP / Trusted Types 兜着)。
import "./face.js";   // 刷完怎么办(刷成、没成、取消、回哪台):三张刷脸页同一份,挂 globalThis.Face
import { Decrypter, Encrypter, generateX25519Identity, identityToRecipient } from "age-encryption";

/* global __VAULT__, __ABL__, Face */
const VAULT = __VAULT__;                         // 安全盒那几个口的来源(跟 _headers 的 connect-src 是同一个)
const ABL = __ABL__.split(",").filter(Boolean);  // 只给判据消融用;正式打包是空串
const on = (lock) => !ABL.includes(lock);
const SCRYPT_LOGN = "10";                        // 口令文件只认 10 档(设计审 v8 M4:解前读头,不是 10 就拒)
const FIELDS = ["户", "谁的", "叫什么", "类"];
const MARK = "|box1|";
const CLASS_KEY = { "证件": "证件", "卡": "卡和私密", "私密格": "卡和私密", "私密文件": "卡和私密", "系统密码": "卡和私密" };  // 锁 2
const enc = (s) => new TextEncoder().encode(s);
const SALT = crypto.subtle.digest("SHA-256", enc("ALB-5194 person-key PRF salt v1")).then((h) => new Uint8Array(h));  // PRF 盐写死在页里
const STAMP_HEAD = "ALB5194-STAMP ";            // 章在明文第 2 行
const STAMP_INFO = "ALB-5194 item stamp key v1"; // 章钥:HKDF 的 info 写死
const RECOVERY = "_recovery";
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

// 家里那几台和 Apple 的密码:页上写人话,不出 IP、机器名(跟 items._SITE_WORDS 同一组)
const NETS = { visa: "Visa", mastercard: "Mastercard", amex: "Amex", discover: "Discover", jcb: "JCB", diners: "Diners", unionpay: "UnionPay", eftpos: "eftpos", card: "" };   // 跟 items._CARD_WORDS 同一组;认不出卡种的只写尾号
const byAcct = (d, l, r) => String(d).replace(/^(google\.com)#?([^#@]+@.+)$/, `$1${l}$2${r}`);   // 同一站按号分开存的(items._BY_ACCOUNT 同一句)
const SITES = { "192.168.0.1": ["路由器密码", "home router password"], "mac-mini.local": ["Mac mini 密码", "Mac mini password"],
                "macbook-air.local": ["MacBook Air 密码", "MacBook Air password"], "apple.com": ["Apple 账号的密码", "Apple Account password"], "icloud.com": ["iCloud 账号的密码", "iCloud account password"] };
const homeBox = (d) => /^[\d.]+$|\.local$/.test(d);        // 没登过名的家里设备:不印 IP、机器名(items.HOME_BOX 同一句)
const up = (s) => String(s || "").replace(/^[a-z]/, (c) => c.toUpperCase());   // 户名照人名写法大写开头(他 12-13 19:2x「A 要打头大写」)
const T = {
  zh: { title: "安全盒", list: "这次使用", count: (n) => `共 ${n} 样`, btn: "刷脸交出", working: "正在交…", stampGo: (k, n, big) => `正在补 ${k + 1} / ${n}，${big ? "这一样大，约一分钟，" : ""}别切走…`,
        done: "交好了\n助手已经收到，可以回 Telegram 了", back: "回到 Telegram", ok: "刷好了", refused: (n, why) => `没办成：第 ${n} 样${why}，什么都没动\n回 Telegram 跟助理说一声`,
        changed: (n, what) => `没办成：第 ${n} 样「${what}」被改过，什么都没动\n回 Telegram 跟助理说一声，请他重存这一样`,
        why: { 0: "解不开", 1: "里面装的跟列给你看的不是同一样", 2: "封它的那把钥匙不对" },
        paySub: "刷脸就是确认付款，卡号不会被保存", payBtn: "💳 刷脸确认付款", cancelPay: "不付了，取消",
        payCancelled: "取消了，这笔不会付\n可以回 Telegram 了", paid: "确认好了，助手这就去付\n可以回 Telegram 了",
        cancelDown: "这会儿没连上，稍等一下再点一次。",
        btnToPin: "🔑 他说钥匙生成好了，点这里收钥匙", pinAlready: "这几把钥匙你都收好了\n可以回 Telegram 了", btnCodes: "🔓 刷脸接着换\u2060上", btnPin: "🔐 刷脸收钥匙", pinSave: "🔒 收下新的钥匙",
        pinNotYet: "他那边钥匙还没生成好。等他说好了，再点一次下面那颗键。",
        pinAgain: "这一户的钥匙跟你收过的不一样。只有他刚跟你说了「作废重来」，才点下面那颗键收下；不然就是有人在动手脚，别点。", pinDone: "收好了，以后每次开，这台手机都会先核这把钥匙，被换过会直接拦下\n可以回 Telegram 了",
        btnVoid: "作废重来", voidHint: "作废还没封好的这几户，你再点各户链接重新换一次，家里人再收一次钥匙。", voided: (n) => `作废了 ${n} 户\n回 Telegram 重新点各户的链接再换一次`, voidNone: "这几户都已经封好了，不能作废\n回 Telegram 跟助理说一声",
        cutDown: "这会儿没接上，稍等一下再点一次。\n等下页上要是又给一串恢复码，以新的那串为准。",
        stale: "没交：你在另一张屏上已经先做完了一户，这张是那之前打开的\n回 Telegram 重新点开这一户的链接再做一次（刚才这张显示的恢复码不用记）",
        badHouseKey: "没办成：安全盒递来的这一户的钥匙跟你手机上记的那把对不上，什么都没动\n回 Telegram 跟助理说一声",
        toSafari: "正在打开 Safari…", toSafariSlow: "没跳过去？点右上角 ⋯，选「在 Safari 中打开」。",
        noKey: "没成：这次刷脸没解开你的钥匙，什么都没动\n回 Telegram 跟助理说一声", cantDo: "没成：这一单安全盒办不了\n回 Telegram 跟助理说一声", windowClosed: "换上的时间已经过了\n回 Telegram 跟助理说一声", tooBig: "这一样跟别的一起太大，这次没给", openOne: "单独打开这一样（要再刷一次）",
        noPrf: "这把通行密钥给不出开盒子要的那一样\n回 Telegram 跟助理说一声",
        doc: { passport: "护照", licence: "驾照", medicare: "Medicare 卡", concession: "优待卡", visa: "签证", other: "证件" },
        of: (who, what) => (who ? `${up(who)} 的${/^[A-Za-z0-9]/.test(what) ? " " : ""}${what}` : what), card: (net, l4) => `${NETS[net] ?? up(net)}${net === "card" ? "" : " "}尾号 ${l4} 那张卡`, form: (n) => (n ? `私密信息：${n}` : "私密信息（还没写说明）"),
        scan: (n) => (n ? `文件：${n}` : "文件（还没写说明）"), site: (d) => SITES[d]?.[0] || (homeBox(d) ? "家里一台设备的登录" : `${byAcct(d, "（", "）")} 的登录`.replace("） ", "）")), key: (n) => (n ? `钥匙：${n}` : "系统钥匙（还没写说明）"), totp: (d) => (d && d[0] !== "#" ? `${byAcct(d, "（", "）")} 的验证码`.replace("） ", "）") : "验证码"), any: "一样东西",
        cls: { "证件": "证件", "私密格": "私密信息", "私密文件": "私密文件" },
        win: (who, cls, n) => `另外 ${up(who)} 的${cls} ${n} 样，15 分钟内助手不用再叫你刷`,
        hold: (m) => `⏱️ 刷这一次，管 ${m % 60 ? `${m} 分钟` : `${m / 60} 小时`}，这段时间助手用它不用再叫你刷`,
        store: "这次存：", del: "这次删：", keep: "不刷就什么都不动", swap: "原来那份会换掉，", gone: "删了就找不回来，不刷就什么都不动", btnConfirm: "🔓 刷脸确认", doneConfirm: "确认好了\n可以回 Telegram 了", doneStore: "存好了\n可以回 Telegram 了", doneDelete: "删好了\n可以回 Telegram 了",
        enrollTitle: "安全盒 · 登记这台手机", btnEnroll: "🔐 刷脸建这台手机的钥\u2060匙", enrolled: "建好了。等他说钥匙生成好了，再点下面那颗键收钥匙。",
        already: "这台手机已经登记过了。", notSynced: "这把通行密钥不会同步备份，换手机就开不了\n在设置里打开 iCloud 钥匙串（密码），再点一次上面那颗键",
        cutTitle: "安全盒 · 换上", cutHint: "刷一下脸就换上，钥匙会包给这几个人：", cutSolo: "这一户只有你自己。",
        row: (who, keys) => `${who} · 包给他：${keys}`, keyName: { "证件": "证件", "卡和私密": "卡和私密" }, sep: "、",
        btnCut: "🔓 刷脸换上这一户", recovery: "这是恢复码，抄在纸上收好（手机全丢了靠它找回）：", copied: "抄好了",
        relogged: "重新登记好了", moved: "没交：这张页打开以后，家里有人重新登记过\n回 Telegram 再点一次刚才那颗键",
        isThem: (names) => `${names} 在自己手机上重新登记过。是本人刚弄的，点下面这颗，钥匙就重新包好；不知道这回事就别点，回 Telegram 跟助理说一声。`, btnIsThem: (names) => `✅ 是 ${names} 本人`,
        keepTitle: "安全盒 · 备用开法", keepWhat: "给你自己多存一条开安全盒的办法，就存在你手机里。点一下，接着连刷三次脸。", btnKeep: "🔐 刷脸弄备用", keepGo: "连着刷三次脸，别切走…",
        keepDone: "备用的开法弄好了", keepFail: "备用没弄成，原来的照旧能用\n回 Telegram 跟助理说一声", keepBad: (w) => `备用弄好了，可是这几户你现在打不开：${w}\n回 Telegram 跟助理说一声`,
        doneCut: "换好了\n可以回 Telegram 了", doneFail: "没交上去\n关掉页，回 Telegram 再点一次链接", notEnrolled: (w) => `还有人没登记：${w}\n等他们登记好，回 Telegram 再点一次`,
        stampTitle: "安全盒 · 补章", stampWhat: "这次补章：", btnStamp: "🔓 刷脸补章", doneStamp: (n) => `✅ 全部补完了，${n} 样都存好了\n可以回 Telegram 了`,
        stampPart: (k, m) => `补好了 ${k} 样，都存下了；还剩 ${m} 样\n回 Telegram 再点一下那颗补章按钮，刷一次脸补完（Telegram 里已经说补完了的，就不用再点）。`,
        laterRefused: (word, n, why) => `${word}补章停在第 ${n} 样：${why}，补好的都存下了\n回 Telegram 跟助理说一声`,
        nothingToStamp: "这一户已经全部补完了\n可以回 Telegram 了", viewWhat: "这次看：", btnView: "🔓 刷脸看", doneView: "看到了，证件在下面\n看完可以回 Telegram 了", noneShown: "这几样都没看到，原因在下面\n可以回 Telegram 了",
        noPerm: "你没有看这一样的权限\n可以回 Telegram 了", notStored: "安全盒里还没有这一样\n可以回 Telegram 了",
        stampAlso: "这一刷顺手盖章（看一眼是不是你们存的）：", stampLine: (when, what) => `${when} 存的 ${what}`,
        when: (d, today) => today ? `${p2(d.getHours())}:${p2(d.getMinutes())}` : `${d.getMonth() + 1}月${d.getDate()}日 ${p2(d.getHours())}:${p2(d.getMinutes())}` },
  en: { title: "Safe Box", ok: "Done", list: "Handing over:", count: (n) => `${n} in total`, btn: "Hand over with Face\u00a0ID",
        working: "Handing over…", stampGo: (k, n, big) => `Sealing ${k + 1} / ${n}, ${big ? "this one is large and takes about a minute, " : ""}stay on this page…`, done: "Done\nYour assistant has it. You can go back to Telegram.", back: "Back to Telegram",
        refused: (n, why) => `Didn't go through: item ${n} ${why}. Nothing was changed.\nGo back to Telegram and tell your assistant.`,
        changed: (n, what) => `Didn't go through: item ${n} "${what}" has been changed. Nothing was changed.\nGo back to Telegram and ask your assistant to save it again.`,
        why: { 0: "couldn't be opened", 1: "isn't what was listed", 2: "was locked with the wrong key" },
        paySub: "Face\u00a0ID confirms the payment. Your card number won't be saved.", payBtn: "💳 Confirm payment with Face\u00a0ID",
        cancelPay: "Don't pay, cancel", payCancelled: "Cancelled. This won't be paid.\nYou can go back to Telegram.",
        paid: "Confirmed. Your assistant will pay now.\nYou can go back to Telegram.", cancelDown: "Can't connect right now. Wait a moment and tap again.",
        btnToPin: "🔑 Tap here once they say the keys are ready", pinAlready: "You already have all these keys.\nYou can go back to Telegram.",
        btnCodes: "🔓 Carry on switching over with Face\u00a0ID", btnPin: "🔐 Get the keys with Face\u00a0ID", pinSave: "🔒 Keep the new\u00a0keys",
        pinNotYet: "The keys aren't ready yet. Tap the button below again once they say they are.",
        pinAgain: "This household's keys aren't the ones you already have. Only tap the button below if they've just told you they started over; otherwise someone is tampering, so don't tap.", pinDone: "Saved. From now on this phone checks this key every time and blocks it if it's been swapped.\nYou can go back to Telegram.",
        btnVoid: "Start over", voidHint: "This cancels the households not sealed yet. Open each household's link again to redo it, and everyone gets the keys again.",
        voided: (n) => `Cancelled ${n} household${n === 1 ? "" : "s"}.\nGo back to Telegram and open each household's link again.`, voidNone: "These households are already sealed and can't be cancelled.\nGo back to Telegram and tell your assistant.",
        cutDown: "Can't connect right now. Wait a moment and tap again.\nIf the page then shows another recovery code, keep the new one.",
        stale: "Not saved: you finished another household on a different screen after this one was opened.\nGo back to Telegram and open this household's link again (ignore the recovery code shown here).",
        badHouseKey: "Didn't go through: the household key Safe Box sent doesn't match the one your phone remembers. Nothing was changed.\nGo back to Telegram and tell your assistant.",
        toSafari: "Opening Safari…", toSafariSlow: "Didn't switch? Tap ⋯ at the top right and choose \"Open in Safari\".",
        noKey: "That didn't work: this Face\u00a0ID didn't unlock your key. Nothing was changed.\nGo back to Telegram and tell your assistant.", cantDo: "That didn't work: Safe Box can't do this one.\nGo back to Telegram and tell your assistant.", windowClosed: "The switch-over window has closed.\nGo back to Telegram and tell your assistant.", tooBig: "Too large to show with the others this time.", openOne: "Open this one on its own (Face\u00a0ID again)",
        noPrf: "This passkey can't open the box.\nGo back to Telegram and tell your assistant.",
        doc: { passport: "passport", licence: "licence", medicare: "Medicare card", concession: "concession card", visa: "visa", other: "ID" },
        of: (who, what) => (who ? `${up(who)}'s ${what}` : what), card: (net, l4) => `${NETS[net] ?? up(net)}${net === "card" ? "" : " "}card ending ${l4}`, form: (n) => (n ? `private info: ${n}` : "private info (no description yet)"),
        scan: (n) => (n ? `file: ${n}` : "file (no description yet)"), site: (d) => SITES[d]?.[1] || (homeBox(d) ? "login for a device at home" : `${byAcct(d, " (", ")")} login`), key: (n) => (n ? `key: ${n}` : "system key (no description yet)"), totp: (d) => (d && d[0] !== "#" ? `${byAcct(d, " (", ")")} 2-step codes` : "2-step codes"), any: "saved item",
        cls: { "证件": "IDs", "私密格": "saved private details", "私密文件": "saved files" },
        win: (who, cls, n) => `Also ${up(who)}'s other ${cls} (${n}), so your assistant won't ask you again for 15 minutes`,
        hold: (m) => `⏱️ This Face\u00a0ID covers ${m % 60 ? `${m} minutes` : m === 60 ? "1 hour" : `${m / 60} hours`}; your assistant won't ask you again for it until then`,
        store: "Saving:", del: "Deleting:", keep: "Without Face\u00a0ID, nothing changes.", swap: "This replaces the one you had. ", gone: "Once deleted it can't be brought back. Without Face\u00a0ID, nothing changes.", btnConfirm: "🔓 Confirm with Face\u00a0ID", doneConfirm: "Confirmed.\nYou can go back to Telegram.", doneStore: "Saved.\nYou can go back to Telegram.", doneDelete: "Deleted.\nYou can go back to Telegram.",
        enrollTitle: "Safe Box · Set up this phone", btnEnroll: "🔐 Make this phone's key with Face\u00a0ID",
        enrolled: "Done. Once they say the keys are ready, tap the button below to get the keys.",
        already: "This phone is already set up.",
        notSynced: "This passkey won't be backed up, so a new phone couldn't open the box.\nTurn on iCloud Keychain (Passwords) in Settings, then tap the button above again.",
        cutTitle: "Safe Box · Switch over", cutHint: "Scan your face to switch over. The household key goes to these people:", cutSolo: "You're the only one in this household.",
        row: (who, keys) => `${who} · gets: ${keys}`, keyName: { "证件": "IDs", "卡和私密": "cards & private" }, sep: ", ",
        btnCut: "🔓 Switch this household over with Face\u00a0ID",
        recovery: "This is the recovery code. Write it on paper and keep it safe (it's how you get back in if every phone is lost):",
        keepTitle: "Safe Box · Spare", keepWhat: "This saves a second way to open your Safe Box on your phone. Tap once, then use Face\u00a0ID three times in a row.", btnKeep: "🔐 Set up the spare with Face\u00a0ID", keepGo: "Face\u00a0ID three times in a row, stay on this page…",
        keepDone: "The spare is ready.", keepFail: "The spare wasn't saved. Your usual way still works.\nGo back to Telegram and tell your assistant.", keepBad: (w) => `The spare is ready, but you can't open these households right now: ${w}\nGo back to Telegram and tell your assistant.`,
        copied: "I've written it down", relogged: "You're set up again.",
        moved: "Not saved: someone set up their phone again after this page was opened.\nGo back to Telegram and tap the same button once more.",
        isThem: (names) => `${names} set up their phone again. If it was really them, tap below to give them the keys again. If you don't know about this, don't tap; go back to Telegram and tell your assistant.`, btnIsThem: (names) => `✅ Yes, it was ${names}`, doneCut: "Switched over.\nYou can go back to Telegram.", doneFail: "Didn't go through.\nClose this page, go back to Telegram and open the link again.", notEnrolled: (w) => `Not set up yet: ${w}.\nOnce they have, go back to Telegram and tap again.`,
        stampTitle: "Safe Box · Seal", stampWhat: "Sealing:", btnStamp: "🔓 Seal these with Face\u00a0ID", doneStamp: (n) => `✅ All done: ${n} sealed and saved.\nYou can go back to Telegram.`,
        stampPart: (k, m) => `Sealed ${k}, all saved; ${m} left.\nGo back to Telegram, tap the seal button again and use Face\u00a0ID once to finish (if Telegram already says it is all done, no need).`,
        laterRefused: (word, n, why) => `${word}Sealing stopped at item ${n}: it ${why}; what was already sealed is saved.\nGo back to Telegram and tell your assistant.`,
        nothingToStamp: "Everything here is already sealed.\nYou can go back to Telegram.", viewWhat: "Viewing:", btnView: "🔓 View with Face\u00a0ID", doneView: "Here it is, below.\nYou can go back to Telegram when you're done.", noneShown: "None of these came up; the reasons are below.\nYou can go back to Telegram.",
        noPerm: "You don't have permission to see this one.\nYou can go back to Telegram.", notStored: "This one isn't in the Safe Box yet.\nYou can go back to Telegram.",
        stampAlso: "Also sealing these (check they're things your family saved):", stampLine: (when, what) => `${what}, saved ${when}`,
        when: (d, today) => (today ? "" : `${d.getDate()} ${["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][d.getMonth()]} `)
          + `${p2(d.getHours())}:${p2(d.getMinutes())}` },
};

const $ = (id) => document.getElementById(id);
const p2 = (n) => String(n).padStart(2, "0");
const put = (el, t) => { if (on("L3")) el.textContent = t; else el.innerHTML = t; };   // 锁 3
const u2b = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const b2u = (buf) => { const a = new Uint8Array(buf); let s = ""; for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode(...a.subarray(i, i + 0x8000)); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64 = (u) => { u = new Uint8Array(u); let s = ""; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000)); return btoa(s); };
const cat = (...xs) => { const u = new Uint8Array(xs.reduce((a, x) => a + x.length, 0)); let o = 0; for (const x of xs) { u.set(x, o); o += x.length; } return u; };
const M = {}; const mark = (k) => { M[k] = Math.round(performance.now()); };
window.__box = { M, getCalls: 0, getAllow: null };   // 判据读数(调了几次 get、带没带 allowCredentials);不碰值
class Refuse extends Error { constructor(n, lock, what) { super(`refused ${n}/${lock}`); this.n = n; this.lock = lock; this.what = what; } }
const fail = (why) => Object.assign(new Error(why), { why });

const RAW = location.hash.slice(1);
// 旧的那张标签还开着时再点一颗键(新的、同一颗都算),Safari 只换 # 后面那截、不重新载入,人看到的还是上一屏(12-22 模拟器撞见):照点的那颗重来
// (下面擦网址用的 replaceState 不触发这个)
addEventListener("hashchange", () => location.reload());
const h = new URLSearchParams(RAW);
const MODE = ["u", "e", "c", "s", "v"].find((k) => h.has(k)) || "";
const code = h.get("e") || h.get("c") || h.get("s") || "";
let rid = h.get("u") || (MODE === "s" ? "s:" + code : "");
let L = T[h.get("l") === "en" ? "en" : "zh"]; Face.use(h.get("l") || "", h.get("p") === "1");
const useEn = () => { L = T.en; Face.use("en"); };
try { history.replaceState(null, "", location.pathname + (h.get("l") === "en" ? "#l=en" : "")); } catch (e) { /* 不留在历史里;只留语言,旧标签重新载入那一屏英文户照旧英文 */ }

// 刷完「回到 Telegram」回哪台(ALB-5194 他 12-15 10:48「应该直接回来的吧，以前是」):链接上带的发键那台(b)交给安全盒,
// 它只认自家名单里的、回 bot;开锁单它直接回单上那台。有就用 https://t.me/<台>(Safari 不弹「在 Telegram 中打开?」),没有照旧 tg://
const BACK = /^[A-Za-z0-9_]{3,40}$/.test(h.get("b") || "") ? h.get("b") : "";
// 走哪条路去安全盒(他 01-02 08:40「安全盒现在这个网站很慢」):安全盒在芬兰,手机直连光建连接、握手就要三四个来回、每个约 0.34 秒。
// 先走本站 /box(relay.mjs,手机只跟近处的 Cloudflare 握手,后面那段它走骨干网);头一问没有转发那段的记号(没接上、出错页、4 秒没回头)
// 就改直连、这一页到底都直连。只有头一问(列单,重开页本来就会再问一遍)会问两次;交料、交单不重发。
// 只有开盒、付款(#u=)走:看证件那种刷完回的是原图,登记、换盒的链接号能顶替本人,那几样不给中间多一双眼睛(整包审 01-02 第 1、5 条)。
let base = MODE === "u" ? null : VAULT;
async function reach(path, init) {
  if (base === null) {
    const stop = new AbortController(), t = setTimeout(() => stop.abort(), 4000);   // 只等到回包开头:正文慢是他网慢,不掐
    try {
      const r = await fetch(`/box/${path}`, { ...init, signal: stop.signal });
      if (r.headers.get("Box-Via")) { base = ""; return r; }
    } catch (e) { /* 近路不通 */ } finally { clearTimeout(t); }
    base = VAULT;
  }
  return fetch(`${base}/box/${path}`, init);
}
async function api(path, body) {
  try {
    const r = await reach(`${path}?r=${encodeURIComponent(rid)}`, { method: "POST",
      headers: { "Content-Type": "text/plain" },   // 写 text/plain 浏览器就不先来一趟「准不准跨站」(手机上一趟约 0.4 秒;他 12-15 20:58「能优化就优化」);安全盒不看这一格,认的是单号和刷脸签名
      body: JSON.stringify({ unlock_request_id: rid, ...(code ? { code } : {}), ...(BACK ? { back: BACK } : {}), ...body }) });
    const j = await r.json();
    Face.bot(j);
    return j;
  } catch (e) { return { ok: false, why: "vault_down" }; }
}
// 没拿到 / 没交成(断线、安全盒重启那一下前门回网页、读到一半断、料放久了扔了)⇒ 走 lost():读得出安全盒的 why 照它,读不出当没接上。
// 拿到了却解不开、对不上才是 Refuse(那一报助手会跟他说解不开、找开发;设计审 12-15 B1、I1)
const notGot = (out) => Object.assign(fail("vault_down"), { out: out && out.why ? out : { ok: false, why: "vault_down" } });
const RETRY = new Set(["error", "crypto_error"]);   // 再点一次会好的;别的(没登记、办不了)再点结果一样(列全表第 27 行)
// 安全盒回「不行」统一走这里:那一句和留不留键由 face.js 照 why 定;这页自己才有的两句(时窗过了、办不了)带过去。
// 再来一次 = 整页照原链接重来(单还在就续上,已经刷开的回「刷好了」)。
const reload = () => { location.replace("#" + RAW); location.reload(); };   // replace:不多一格历史,点回 Telegram 时这页才关得掉
function lost(o) {
  if (o.why === "already_opened") return end("", "DONE-OK", o.override ? Face.w("adminOpened") : "");   // 刷开过又点、两人同开一条
  document.title = "DONE-ERROR";
  Face.fail(o, reload, o.say ? o.say : o.why === "no_boxcut_window" ? L.windowClosed : !o.why || RETRY.has(o.why) || Face.knows(o.why) ? "" : L.cantDo);
  window.__box.said = $("note").textContent;
}

// 这一行的人话:谁的、哪一种只照这一行四格拼(拼的就是要比的那几格);私密信息、文件、钥匙后面那一句是存的时候写下的「这是什么」
// (x.say,ALB-5077 第 20 格),没写就照实说还没写,不印格名。证件、卡、网站永远不看 say —— 拿一句说明没法把一张卡说成别的
function label(x) {
  const [pre, a, b] = x.叫什么.split(":");
  if (pre === "id") return L.of(a, L.doc[b] || b);
  const own = pre === "form" || pre === "scan" || pre === "key";
  const what = own ? L[pre](x.say) : pre === "card" ? L.card(a, b) : pre === "site" || pre === "totp" ? L[pre](a) : L.any;
  return L.of(x.户, what);
}
const idOf = (x) => `${x.户}|${x.叫什么}`;       // 数几样、并行都照这一样认,不照印出来的字(两样的说明可能写得一样)
const slotOf = (row) => `${row.户}|${row.把}`;

function innerOf(plain) {                        // 明文第一行(绑定行)末尾的里层名字;没有就 null
  const nl = plain.indexOf(10);
  const line = new TextDecoder().decode(plain.subarray(0, nl < 0 ? 0 : nl));
  const i = line.indexOf(MARK);
  if (i < 0) return null;
  try { const x = JSON.parse(line.slice(i + MARK.length)); return line.startsWith(`${x.户}|user|`) ? x : null; } catch (e) { return null; }
}

// ── 暗记(v9 第 6 条):明文 = 第 1 行绑定行 + 第 2 行章(有的话)+ 正文;章 = HMAC(章钥, 第 1 行整行 + 换行 + 正文) ──
function splitStamp(plain) {
  const nl = plain.indexOf(10);
  const line1 = plain.subarray(0, nl < 0 ? 0 : nl), rest = plain.subarray(nl + 1);
  const head = enc(STAMP_HEAD);
  if (rest.length > head.length && head.every((c, i) => rest[i] === c)) {
    const nl2 = rest.indexOf(10);
    let stamp = null;
    try { stamp = unb64(new TextDecoder().decode(rest.subarray(head.length, nl2 < 0 ? rest.length : nl2))); } catch (e) { /* 坏章 = 没章 */ }
    return { line1, stamp, body: nl2 < 0 ? new Uint8Array(0) : rest.subarray(nl2 + 1) };
  }
  return { line1, stamp: null, body: rest };
}
const stampKeys = new Map();
function stampKey(houseSk) {                     // 章钥:HKDF-SHA256(户 age 私钥串的字节)→ HMAC-SHA256;服务器只有户公钥,算不出
  if (!stampKeys.has(houseSk)) stampKeys.set(houseSk, crypto.subtle.importKey("raw", enc(houseSk), "HKDF", false, ["deriveKey"]).then((ikm) =>
    crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc(STAMP_INFO) }, ikm,
      { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"])));
  return stampKeys.get(houseSk);
}
const stampInput = (p) => cat(p.line1, new Uint8Array([10]), p.body);
async function withStamp(houseSk, p) {
  const st = new Uint8Array(await crypto.subtle.sign("HMAC", await stampKey(houseSk), stampInput(p)));
  return cat(p.line1, new Uint8Array([10]), enc(STAMP_HEAD + b64(st) + "\n"), p.body);
}
async function stampOk(houseSk, p) {
  return !!p.stamp && crypto.subtle.verify("HMAC", await stampKey(houseSk), p.stamp, stampInput(p));
}
const sealTo = async (pub, plain) => { const e = new Encrypter(); e.addRecipient(pub); return e.encrypt(plain); };

// ALB-5194 12-16(他 17:13「一按钮过去，它一摁它一刷一刷脸回来就结束了」、17:05 不对码):他那屏首刷 / 重开刷完当场包给家里人(wrapAll),
// 不再逐行对码。成了写换好、收起作废键和名单;没成写那句没成的话(tail 跟在后面),回 false 由重开屏留作废键。
async function wrapEnd(tail = "", onAll = null) {
  const sent = onAll ? await onAll() : true;
  const ok = sent === true;
  if (ok) { $("go2").hidden = true; put($("what"), ""); lines([]); }
  const moved = sent === "moved";               // 这张页开着的时候有人重新登记过:重开就好,不出作废键
  end(ok ? L.doneCut : [L[sent] || L.doneFail, moved ? "" : tail].filter(Boolean).join("\n\n"), ok ? "DONE-OK" : "DONE-ERROR");   // 没包上也给回键(badHouseKey 叫他回 Telegram)
  return ok || moved;
}
// 包给家里人:解开 staged 里他自己那份(mine)、核户公钥跟他口令文件里钉的一样(L6 同一行),
// 包给他口令文件里那一屏名单(seen)上每个人,交 cut_wrap。名单认的是那一屏服务器递来、封进他口令文件的 seen(12-16 起不对码,他 17:05 认了这一下)。
const wrapAll = (kf, mine) => async () => {
  const packages = {}, to = {};
  try {
    for (const [t, rows] of Object.entries(kf.seen || {})) {
      const pin = (kf.pins || {})[t], need = [...new Set(rows.flatMap((r) => r.keys))];
      if (!pin || !rows.length || !need.every((k) => mine[`${t}|${k}`])) continue;   // 已拨(包已齐)的户不在 mine 里
      const sk = {};
      for (const k of need) {
        const d = new Decrypter(); d.addIdentity(kf.age);
        sk[k] = (await d.decrypt(unb64(mine[`${t}|${k}`]), "text")).trim();
        if (on("L6") && (await identityToRecipient(sk[k])) !== pin[k]) { window.__box.wrapped = "bad_house_key"; return "badHouseKey"; }
      }
      packages[t] = {};
      to[t] = Object.fromEntries(rows.map((r) => [r.id, r.age_pub]));   // 这几份封给哪把公钥:服务器跟这一刻的比,有人后来重新登记过就整批不收
      for (const r of rows) packages[t][r.id] = Object.fromEntries(await Promise.all(r.keys.map(async (k) => [k, b64(await sealTo(r.age_pub, enc(sk[k] + "\n")))])));
    }
  } catch (e) { window.__box.wrapped = String(e.message || e); return false; }
  if (!Object.keys(packages).length) { window.__box.wrapped = []; return true; }
  const out = await api("cut_wrap", { packages, to });
  window.__box.wrapped = out.ok ? out.wrapped : out.why;
  return out.why === "moved" ? "moved" : !!out.ok;
};
function recoveryCode() {                        // 恢复码:160 位随机,32 个 base32 字,四个一组
  const r = crypto.getRandomValues(new Uint8Array(20));
  let bits = "", s = "";
  for (const x of r) bits += x.toString(2).padStart(8, "0");
  for (let i = 0; i < 160; i += 5) s += B32[parseInt(bits.slice(i, i + 5), 2)];
  return s;
}

// 取消、没弹出来、刷脸没过:键留着再点一下,不写字(同一张单、同一道挑战接着用);btn = 点的是哪颗(作废重来那一下是下面那颗)
async function passkeyPrf(o, btn = $("go")) {
  for (;;) {
    try { return await passkeyOnce(o); } catch (e) {
      if (!e || e.name !== "NotAllowedError") throw e;
      const said = $("note").textContent, cb = $("cancel"), bar0 = $("bar").hidden;
      window.__box.cancels = (window.__box.cancels || 0) + 1;
      put($("note"), o.note || ""); $("bar").hidden = true; cb.hidden = !cb.onclick;   // note:刷别户的卡时这是谁的卡,再点之前还得看得到
      await clickThen(btn);
      cb.hidden = true; put($("note"), said); $("bar").hidden = bar0;
    }
  }
}
async function passkeyOnce(o) {
  const g = o.get;
  const allow = on("L4") ? (g.allowCredentials || []).map((c) => ({ type: "public-key", id: u2b(c.id) })) : [];
  window.__box.getCalls++; window.__box.getAllow = allow.length;
  const cred = await navigator.credentials.get({ publicKey: { challenge: u2b(g.challenge), rpId: g.rpId, timeout: g.timeout,
    userVerification: "required", allowCredentials: allow,
    extensions: { prf: { eval: { first: await SALT } }, ...(o.lb ? { largeBlob: o.lb } : {}) } } });   // largeBlob:只有备用开法那几下才带(unlock、keepMode),平常刷脸的请求照旧
  const ext = cred.getClientExtensionResults(), out = ext.prf?.results?.first, blob = ext.largeBlob?.blob;
  const r = cred.response;
  const assertion = { id: cred.id, rawId: b2u(cred.rawId), type: cred.type, clientExtensionResults: {},
    response: { clientDataJSON: b2u(r.clientDataJSON), authenticatorData: b2u(r.authenticatorData), signature: b2u(r.signature),
                ...(r.userHandle ? { userHandle: b2u(r.userHandle) } : {}) } };
  return { prf: out ? new Uint8Array(out) : null, assertion, credId: assertion.rawId,
           blob: blob && blob.byteLength ? new Uint8Array(blob) : null, written: ext.largeBlob?.written === true };
}
// 同一把钥匙在这台手机上再刷一下(读 / 写通行密钥自己那一格);这一下的签名不交给服务器,挑战页自己出
const again = (o, credId, lb) => ({ ...o, lb, get: { ...o.get, challenge: b2u(crypto.getRandomValues(new Uint8Array(32))), allowCredentials: [{ id: credId }] } });

// 口令文件:标准 age 口令文件(PRF 当口令,scrypt 10 档),里面一份 JSON {v, age: 人钥匙[, pins: {户: {把: 户公钥}}][, rec: 恢复码公钥]
//   } —— 没钉的户一律不开(谁的口令文件都一样:挡服务器递回钉之前那份旧口令文件 + 自造户钥匙;整包审 1123-1520 B1)
async function openKeyfile(keyfileB64, prf) {
  const file = unb64(keyfileB64);
  const stanza = new TextDecoder().decode(file.subarray(0, 256)).split("\n")[1] || "";
  const f = stanza.split(" ");
  if (f[0] !== "->" || f[1] !== "scrypt" || f[3] !== SCRYPT_LOGN) throw new Refuse(0, 0);   // M4:只认 10 档,解前读头
  const d = new Decrypter(); d.addPassphrase(b64(prf));
  const k = JSON.parse(await d.decrypt(file, "text").catch(() => { throw new Refuse(0, 0); }));
  if (typeof k.age !== "string") throw new Refuse(0, 0);
  return k;
}
// 开他 / 她的口令文件 → { kf, pass }。先照刷脸那一下手机算的值;开不了(或手机没给值)才再刷一下,读通行密钥自己那一格里存的备用(keepMode 写的)。
// 那第二下不管出什么错、没存过,都照第一下的结果报(没解开照样报到单上,助手收得到信)。要重封口令文件的用 pass:真开成的那把,值变过也还是同一把,备用不失效。
async function unlock(o, keyfile, got) {
  let why = fail("noPrf");
  if (got.prf) try { return { kf: await openKeyfile(keyfile, got.prf), pass: b64(got.prf) }; } catch (e) { why = e; }
  if (on("SP")) try {
    const { blob } = await passkeyOnce(again(o, got.credId, { read: true }));
    if (blob) { const kf = await openKeyfile(keyfile, blob); window.__box.spare = true; return { kf, pass: b64(blob) }; }
  } catch (e) { /* 照第一下的结果 */ }
  throw why;
}
async function sealKeyfile(passphrase, k) {
  const e = new Encrypter(); e.setPassphrase(passphrase); e.setScryptWorkFactor(Number(SCRYPT_LOGN));
  return b64(await e.encrypt(JSON.stringify(k)));
}

// 取第 i 样的密文(只有密文,开它要刷脸)
async function fetchItem(i) {
  let out = null;
  try {
    const r = await reach(`item?r=${encodeURIComponent(rid)}&n=${i}`);
    if (r.ok) return new Uint8Array(await r.arrayBuffer());
    out = await r.json();
  } catch (e) { /* 断线、回的不是安全盒的话 */ }
  throw notGot(out);
}
// ALB-5194 第 16 格(他 12-15 12:29「我这边应该让我一瞬间就做完了」):手机上每跑一趟约 0.4 秒,小件(号、密码)不一样样排队 ——
// 清单一到就先取好(取不到不吭声,刷完再取、那时才报),刷完一起解、一起交。大件(照片、文件)照旧一样一样来,不一起占流量和内存。
const small = (row) => (row.bytes || 0) <= 32768;
const prefetch = (o) => { o.pre = o.list.map((row, i) => (small(row) ? fetchItem(i).catch(() => null) : null)); };
async function each(list, f) {                    // list = [[i, row, …]]
  await Promise.all(list.filter(([, row]) => small(row)).map((x) => f(...x)));
  for (const x of list) if (!small(x[1])) await f(...x);
}

// 一刷:认人 → 解口令文件 → 解户钥匙包(L6)→ 该交的整份解、比(锁 1、2)、核章或盖章 → 封给一次性公钥 / 封回户公钥 → 交 → finish
// how.me(assertion, credId) 认出是谁(开盒 / 补章从清单里找;看证件那一单签名交上去由安全盒认,认了才给料)
async function hand(o, how) {
  mark("click");
  const { prf, assertion, credId } = await passkeyPrf(o); mark("get");
  const me = await how.me(assertion, credId);
  if (!me) throw new Refuse(0, 0);
  const give = (row) => !row.stamp_only && (!row.win || ((row.for == null || row.for.includes(me.id)) && !!me.packages[slotOf(row)]));
  // ALB-5194 12-13、12-15:先只办这一单要交的(how.done 当场写「刷好了」),别的挂着待盖章的留到交完以后 ——
  // 拿这一单口令一样一样盖、当场交、服务器当场落,不让他等(他 12-15 12:29「我这边应该让我一瞬间就做完了」)。
  // 小的先、大的最后;页被挂起只是暂停,被关掉已落的不丢(下一刷只列剩下的)。补章那一屏(how.resume)没有要交的,全在后面这一段。
  const mine = (row) => !!me.packages[slotOf(row)], resume = !!how.resume, all = o.list.map((row, i) => [i, row]);
  const rows = all.filter(([, row]) => give(row));   // 「刷一次 15 分钟」的同类那几样照旧一起交:刷完他马上点回,这页就关了,挪到后面会交不到
  const later = all.filter(([, row]) => !give(row) && row.unstamped && mine(row)).sort((a, b) => (a[1].bytes || 0) - (b[1].bytes || 0));
  const sealed = [], stamps = [];
  const houseKey = {};
  if (rows.length || later.length) {
    const { kf } = await unlock(o, me.keyfile, { prf, credId }); mark("keyfile");
    for (const [slot, pkg] of Object.entries(me.packages)) {
      const d = new Decrypter(); d.addIdentity(kf.age);
      const sk = (await d.decrypt(unb64(pkg), "text").catch(() => { throw new Refuse(0, 0); })).trim();
      const [t, k] = slot.split("|"), pin = kf.pins && kf.pins[t];
      if (on("L6") && pin && (await identityToRecipient(sk)) !== pin[k]) throw new Refuse(0, 3);   // L6:钉过的户只认钉的那把
      if (on("L6") && on("L6M") && !pin) throw new Refuse(0, 3);   // 没钉这一户 = 递来的是钉之前的旧口令文件(或还没收钥匙),整张拒,谁都一样(整包审 1123-1520 B1)
      houseKey[slot] = sk;
    }
    mark("unwrap");
  }
  async function one(i, row) {                     // 取第 i 样、解、比(锁 1、2)、核章或盖章 → [盖好封回户公钥那份 | null, 交给一次性公钥那份 | null]
    const n = i + 1, sk = houseKey[slotOf(row)];
    if (!sk) throw new Refuse(n, 0);
    const ct = (o.pre && await o.pre[i]) || await fetchItem(i), d = new Decrypter(); d.addIdentity(sk);
    const plain = await d.decrypt(ct).catch(() => { throw new Refuse(n, 0); });
    const inner = innerOf(plain);
    if (on("L1") && (!inner || FIELDS.some((f) => inner[f] !== row[f]))) { plain.fill(0); throw new Refuse(n, 1); }   // 锁 1
    if (on("L2") && CLASS_KEY[inner?.类] !== row.把) { plain.fill(0); throw new Refuse(n, 2); }                       // 锁 2
    const p = splitStamp(plain);
    let out = plain, st = null, give1 = null;
    if (row.unstamped) {                                                      // 待盖章:盖好、封回这一户这把的户公钥(从户私钥算,不认服务器递的)
      out = await withStamp(sk, p);
      st = await sealTo(await identityToRecipient(sk), out);
    } else if (on("ST") && !(await stampOk(sk, p))) { plain.fill(0); throw new Refuse(n, 4, label(row)); }     // 锁 ST:没章 / 章对不上
    if (give(row)) give1 = await sealTo(o.eph_pub, out);
    plain.fill(0); out.fill(0);
    return [st, give1];
  }
  const post = async (path, i, ct, key) => {
    let j = null;
    try {
      const r = await reach(`${path}?r=${encodeURIComponent(rid)}&n=${i}`, { method: "POST",
        headers: { "Content-Type": "text/plain", ...(key ? { Authorization: `Box ${key}` } : {}) }, body: ct });
      j = await r.json();
    } catch (e) { /* 断线、回的不是安全盒的话 */ }
    if (!j || !j.ok) throw notGot(j);
    return j;
  };
  await each(rows, async (i, row) => {
    const [st, g] = await one(i, row);
    if (st) stamps.push([i, row, st]);
    if (g) sealed.push([i, row, g]);
  });
  mark("sealed");
  // 小件跟交单同一趟带上(how.inline,开盒和付款):刷完只等一个来回。加起来太大的照旧一样样先交
  const puts = how.inline && sealed.every(([, row]) => small(row)) && sealed.reduce((a, [, , ct]) => a + ct.length, 0) < 400000
    ? sealed.map(([i, , ct]) => ({ n: i, ct_b64: b64(ct) })) : null;
  await each([...(puts ? [] : sealed.map((x) => [...x, "put"])), ...stamps.map((x) => [...x, "stamp"])], (i, row, ct, path) => post(path, i, ct));
  mark("put");
  const out = await how.finish(assertion, puts ? { puts } : {});
  mark("delivered");
  if (!out.ok) throw notGot(out);
  window.__box.sent = sealed.map(([i]) => i); window.__box.stamped = stamps.map(([i]) => i);
  window.__box.later = later.length; window.__box.laterDone = 0;
  if (how.done) how.done(out);                     // 这一单办完了:先写「刷好了」,下面那段在这屏后面做,成不成都不动这一屏
  let k = 0, part = null;
  try {
    if (later.length && !out.later_key) throw fail("failed");   // 服务器没给这一单口令(旧服务器 / 单已没了):剩下的下次补
    const stamp = async (i, row) => {              // 认过人了;逐样盖、带这一单口令当场交,服务器收到就落
      if (how.progress) how.progress(k, later.length);
      const slow = how.progress ? setTimeout(() => how.progress(k, later.length, true), 6000) : 0;   // 一样过了 6 秒还没落(真手机上 260KB 那几样约 4 秒)(大照片在手机网速下要近一分钟):页上说一声在传,不像卡死(他 12-13 12:59)
      let j;
      try { const [st] = await one(i, row); j = await post("stamp", i, st, out.later_key); }
      catch (e) { if (e instanceof Refuse && !resume) return; throw e; }   // 开盒 / 付款那一刷:这一样对不上就不盖、留着待盖章,真要用它那一刷才拒、才报;不挡排在后面的
      finally { clearTimeout(slow); }
      if (j.landed !== 1) { if (resume) throw fail("failed"); return; }    // 只数服务器真落了的(设计审 M5、I1)
      window.__box.stamped.push(i); window.__box.laterDone = ++k;
    };
    if (resume) for (const x of later) await stamp(...x);   // 补章那一屏:一样一样来,页上数着
    else await each(later, stamp);                 // 他刷完就点回、页就关了:小件一起盖一起交,趁那一两秒落完;大件排在后面
  } catch (e) {                                    // 盖好的已落:停在这里不算「一样都没交」
    if (e instanceof Refuse) throw Object.assign(e, { after: true, word: "" });
    part = { done: k, left: later.length - k }; window.__box.part = part;
  }
  mark("stamped");
  return { n: sealed.length, stamped: stamps.length + k, out, part };
}

function clickThen(btn = $("go")) {
  btn.hidden = false; put($("back"), "");          // 页上又有键要点:回 Telegram 键先收起(到头了下面那段再亮)
  return new Promise((res) => { btn.onclick = res; if (!on("L4") && btn === $("go")) res(); }).then(() => { btn.hidden = true; });
}
// 每个到头了的结局屏只走这一处(他 12-14 18:29「上面要写清楚已经怎么样怎么样了…下面是回到telegram…按钮要往上面一点」):
// 结论句(第一行办成了什么、第二行下一步)、回 Telegram 键、标题一起写;键紧跟结论句的排法只在 page.css 一处。
// 页上还有键要点的屏(登记完接着收钥匙、他那屏没点完、收钥匙还没生成好)不走这里。回顶:划到底再按完的长清单屏也从结论句看起(设计审 I2)。
// 到头那屏写什么只在 face.js 一处(三张刷脸页同一份):办成只写「刷好了」(line = 要他本人知道的那一句:总管开过哪几样);
// 没成写 text 这一句,没有空着的屏(他 12-15 13:54)。原句 text 留在 __box.said 给测试读。
const end = (text, title = "DONE-OK", line = "") => {
  window.__box.said = text; document.title = title;
  if (title === "DONE-OK" && !(MODE === "v" && !window.__box.shown)) Face.ok(line); else Face.no(text); };   // 看证件没出图不算刷好
function lines(texts) {
  $("list").replaceChildren(...texts.map((k) => { const li = document.createElement("li"); put(li, k); return li; }));
}
// 待盖章清单屏(v9 第 6 条:逐样列名字和存的钟点,他看一眼是不是他们存的;钟点是服务器写的,照实留④)
function stampList(rows) {
  const st = rows.filter((x) => x.unstamped);
  if (!st.length) return;
  const now = new Date();
  put($("stampWhat"), L.stampAlso);
  $("stamps").replaceChildren(...st.map((x) => {
    const d = new Date(x.unstamped * 1000), li = document.createElement("li");
    put(li, L.stampLine(L.when(d, d.toDateString() === now.toDateString()), label(x)));
    return li;
  }));
}
function refusedSay(e) { if (!e.n && e.lock === 0) return L.noKey; if (e.after) return L.laterRefused(e.word, e.n, L.why[e.lock] || L.why[0]); return e.lock === 4 ? L.changed(e.n, e.what || "") : e.lock === 3 ? L.badHouseKey : L.refused(e.n, L.why[e.lock] || L.why[0]); }
async function run(fn, onRefuse) {
  try { await fn(); } catch (e) {
    $("bar").hidden = true;                       // 出错就收条:不能一边写没成、一边条还在动(自查 12-13 15:0x)
    if (e instanceof Refuse) {                    // 设计审 v8 M3:回一行拒了第几样、哪条锁,不带值
      if (onRefuse && !e.after) await onRefuse(e);   // 号交出以后才拒的(积压那几样):请求已办完,不再报到请求上
      window.__box.refused = { n: e.n, lock: e.lock };
      end(refusedSay(e), "DONE-REFUSED");
      if (onRefuse && !e.after) Face.fail({ why: "box_refused" });   // 报到单上了,助手当场收到信:页上不写第几样哪条锁
    } else { window.__box.error = String(e.message || e); if (e.out) lost(e.out); else end(L[e.why] || Face.w("failed"), "DONE-ERROR"); }
  }
}

// ── #u= 开盒(块 1、2)──
async function openMode() {
  mark("start");
  const o = await api("order", {}); mark("order");
  if (!o.ok) { lost(o); return; }
  prefetch(o);
  const confirm = o.confirm === "store" || o.confirm === "delete";
  if (o.pay) {                                       // 整包审 I4:付安全盒里那张卡,整页照线上 k.js 只说付款(他 11-05 07:27)
    Face.use(undefined, true);   // 付款页没接上照 k.js 那句,不提安全盒(修后复核 I4 残)
    const head = String(o.headline || L.payBtn);
    document.title = head; put($("title"), head.replace(" · ", "\n").replace(/([^\u3000-\u9fff]) (?=\d)/g, "$1\u00a0").replace(/\.(?=[a-z])/gi, ".\u200b")); $("title").style.whiteSpace = "pre-line";   // 金额跟币种(AUD 23.40)不断开,窄屏折行照线上旧页;中文后面的数(尾号 4242)照常可折,粘上会把「尾号」拆开
    put($("what"), L.paySub); stampList(o.list); put($("go"), L.payBtn); put($("note"), o.note || "");   // note 只有刷别户的卡才有:这是谁的卡、谁在用
    const cb = $("cancel");                          // 「不付了」(照 k.js v30 A4):只让这一单付不出,不开任何东西;刷脸前才有
    put(cb, L.cancelPay); cb.hidden = false;
    let cancelled = false;
    cb.onclick = async () => {
      cb.disabled = true;
      const r = await api("cancel", {});
      if (!r.ok && r.why !== "vault_down") return lost(r);   // 这一单已经不在等了:照说,不说没连上(设计审 I5)
      if (!r.ok) { cb.disabled = false; put($("note"), L.cancelDown); return; }
      cancelled = true; cb.hidden = true; $("go").hidden = true; end(L.payCancelled, "DONE-CANCELLED"); Face.fail({ why: "cancelled" });
    };
    await clickThen();
    cb.hidden = true;
    if (cancelled) return;
    put($("note"), L.working);
    await run(async () => {
      const r = await hand(o, { me: (a, credId) => o.persons.find((p) => p.cred_ids.includes(credId)),
                                inline: true, finish: (assertion, more) => api("deliver", { assertion, ...more }), done: (out) => end(L.paid, "DONE-OK", out.note) });
      window.__box.delivered = r.n;
      if (!r.out.note) Face.home();
    }, (e) => api("deliver", { refused: { n: e.n, lock: e.lock } }));
    return;
  }
  put($("what"), confirm ? (o.confirm === "store" ? L.store : L.del) : o.line || L.list); $("what").classList.toggle("line", !confirm && !!o.line);   // o.line:拿去干什么(安全盒照用途写的,跟聊天里那句同一句)
  // 本单那几样逐样一行(只照这一行四格拼);整类行按 户 + 类 合成一句,字由页拼、不用安全盒递来的句子(设计审 M1)
  const seen = new Map(), groups = new Map();
  for (const x of confirm ? o.rows : []) { if (x.叫什么) seen.set(idOf(x), label(x)); else if (x.what) seen.set(`|${x.what}`, String(x.what)); }
  for (const x of o.list) {
    if (x.stamp_only) continue;
    if (x.win) { const g = `${x.户}|${x.类}`; groups.set(g, (groups.get(g) || new Set()).add(idOf(x))); }
    else if (!confirm) seen.set(idOf(x), label(x));
  }
  lines([...seen.values(), ...(o.hold_min ? [L.hold(o.hold_min)] : []), ...[...groups.entries()].map(([g, set]) => { const [who, cls] = g.split("|"); return L.win(who, L.cls[cls] || cls, set.size); })]);
  // 几样 + 刷了会怎样:换掉旧的 / 删了找不回来、打开后交给哪台(安全盒按进程认的)、不刷就什么都不动(ALB-5077 第 20 格)
  put($("count"), [L.count(seen.size + [...groups.values()].reduce((a, v) => a + v.size, 0)), o.hand,
                   o.confirm === "delete" ? L.gone : `${(o.rows || []).some((x) => x.swap) ? L.swap : ""}${L.keep}`].filter(Boolean).join("\n"));
  stampList(o.list);
  put($("go"), confirm ? L.btnConfirm : L.btn); $("go").classList.toggle("face", !confirm);   // 开盒这颗配刷脸图标(只管长相)
  await clickThen();
  put($("note"), L.working);
  await run(async () => {
    const r = await hand(o, { me: (a, credId) => o.persons.find((p) => p.cred_ids.includes(credId)),
                              inline: true, finish: (assertion, more) => api("deliver", { assertion, ...more }),
                              done: (out) => end(!confirm ? L.done : !(o.rows || []).length ? L.doneConfirm : o.confirm === "delete" ? L.doneDelete : L.doneStore, "DONE-OK", out.note) });   // 交好那屏的记号:这一句第一行当大标题「交好了」、屏底回 Telegram 键(只管长相;page.css 只认这一个记号)
    window.__box.delivered = r.n;
    if (!r.out.note) Face.home();                  // 顺手补的章也交完了才跳(hand 等它们);note 是要他本人看的那一句(总管开过哪几样),有就留在这屏
  }, (e) => api("deliver", { refused: { n: e.n, lock: e.lock } }));
}

// ── #s= 补章那一屏(换上那天第二刷)──
async function stampMode() {
  const o = await api("stamp_order", {});
  if (o.lang === "en" && !h.get("l")) useEn();
  document.title = L.stampTitle; subTitle(L.stampTitle);
  if (!o.ok) { if (o.why === "nothing_to_stamp") end(L.nothingToStamp, "DONE-NOTHING"); else lost(o); return; }   // 没东西可补:没刷脸,不写「刷好了」(整包审 M1)
  rid = o.order_id;
  put($("what"), L.stampWhat);
  const now = new Date();
  lines(o.list.map((x) => { const d = new Date(x.unstamped * 1000); return L.stampLine(L.when(d, d.toDateString() === now.toDateString()), label(x)); }));
  put($("count"), L.count(o.list.length));
  put($("go"), L.btnStamp);
  await clickThen();
  put($("note"), L.working); $("bar").hidden = false;   // 刷脸、解钥匙那一段先亮一根来回跑的条(没 value),第一样起照 k/n 走(设计审 I3)
  await run(async () => {
    const r = await hand(o, { me: (a, credId) => o.persons.find((p) => p.cred_ids.includes(credId)),
                              resume: true, finish: (assertion) => api("stamp_finish", { assertion }), progress: (k, n, big) => { put($("note"), L.stampGo(k, n, big)); bar(k, n, big); } });
    if (r.part) { $("bar").hidden = true; window.__box.result = r.out; end(L.stampPart(r.stamped, r.part.left), "DONE-PART"); return; }
    bar(1, 1); window.__box.result = r.out; end(L.doneStamp(r.stamped), "DONE-OK"); Face.home();
  });
}
function bar(k, n, big) { const b = $("bar"); b.max = n; if (big) b.removeAttribute("value"); else b.value = k; b.hidden = false; }   // 大件传着时条回到来回跑,不停在 k/n 不动(整包审 I2)

// ── #v= 看证件 ──
async function viewMode() {
  const o = await api("view_order", { items: h.get("v") || "" });
  if (!o.ok) { lost(o); return; }
  rid = o.order_id; if (o.lang === "en" && !h.get("l")) useEn();
  document.title = L.title; put($("title"), L.title);
  put($("what"), L.viewWhat);
  const items = (h.get("v") || "").split(",").filter(Boolean);
  lines(items.map((it) => label({ 叫什么: it, 户: "" })));
  put($("go"), L.btnView);
  await clickThen();
  await run(async () => {
    const r = await hand(o, {
      me: async (assertion) => { const a = await api("view_auth", { order_id: rid, assertion }); if (!a.ok) throw notGot(a); o.list = a.list || []; return a.me; },   // 清单认人后才给
      finish: () => api("view_finish", { order_id: rid }) }).catch((e) => {
      if (e.out && (e.out.why === "no_permission" || e.out.why === "not_stored")) return { out: e.out, shown: false };
      throw e;
    });
    const out = r.out, docs = out.docs || (out.pages ? [{ pages: out.pages }] : [{ why: out.why }]);
    const nodes = [], whys = [], many = docs.length > 1;       // 一页几样:每样上面一行写是谁的什么,没出图的那样写一句;只看一样又没出图 ⇒ 那句就是结论,写在键上面
    const add = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; put(e, text); nodes.push(e); return e; };
    for (const [n, d] of docs.entries()) {
      if (many) add("h2", "doc-what", d.what || (items[n] ? label({ 叫什么: items[n], 户: "" }) : ""));
      if (d.pages) { for (const pg of d.pages) {
        const img = document.createElement("img");
        img.src = URL.createObjectURL(new Blob([unb64(pg.b64)], { type: pg.mime === "image/png" ? "image/png" : "image/jpeg" }));
        img.style.maxWidth = "100%"; nodes.push(img);
      } continue; }
      const why = d.why === "no_permission" ? L.noPerm : d.why === "too_big" ? L.tooBig : L.notStored;
      whys.push(why);
      if (many) add("p", "doc-why", why.split("\n")[0]);
      if (d.why === "too_big" && d.item) {                     // 一发装不下的那样:给一颗单独打开的键
        const a = add("a", "doc-one", L.openOne), q = new URLSearchParams({ v: d.item, ...(BACK ? { b: BACK } : {}), ...(L === T.en ? { l: "en" } : {}) });
        a.href = "#" + q; a.onclick = () => setTimeout(() => location.reload(), 0);
      }
    }
    window.__box.shown = docs.reduce((a, d) => a + (d.pages ? d.pages.length : 0), 0);
    $("view").replaceChildren(...nodes);
    end(!window.__box.shown && !many ? whys[0] : [window.__box.shown ? L.doneView : L.noneShown, ...whys].join("\n\n"), "DONE-OK");
  });
}

// ── #e= 成员登记 ──
async function enrollMode() {
  const b = await api("enroll_begin", {});
  if (b.lang === "en" && !h.get("l")) useEn();
  document.title = L.enrollTitle; subTitle(L.enrollTitle);
  if (!b.ok) { lost(b); return; }
  if (b.already) { put($("note"), L.already); document.title = "DONE-OK"; return toPin(); }
  put($("go"), L.btnEnroll);
  let cred = null, made = null;                    // 建成了就留着:第二下没弹出来、被取消,再点只补读,不重新建
  for (;;) {
    await clickThen();
    try {
      const c = b.create, salt = await SALT;
      if (!cred) {
        cred = await navigator.credentials.create({ publicKey: { ...c, challenge: u2b(c.challenge),
        user: { ...c.user, id: u2b(c.user.id) }, excludeCredentials: (c.excludeCredentials || []).map((x) => ({ ...x, id: u2b(x.id) })),
        extensions: { prf: { eval: { first: salt } } } } });
        made = cred.getClientExtensionResults().prf?.results?.first || null;
      }
      // 口令只用「读」这一下算出来的值,跟以后每次开锁同一种读法(12-22 妈妈登记时用的是「建」那一下的,后来打不开);这一刷不交给服务器
      const a = await navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: c.rp.id,
        userVerification: "required", allowCredentials: [{ type: "public-key", id: cred.rawId }], extensions: { prf: { eval: { first: salt } } } } });
      const first = a.getClientExtensionResults().prf?.results?.first;
      if (!first) throw fail("noPrf");
      const sk = await generateX25519Identity(), pub = await identityToRecipient(sk);
      const keyfile = await sealKeyfile(b64(first), { v: 1, age: sk });
      const credential = { id: cred.id, rawId: b2u(cred.rawId), type: cred.type, clientExtensionResults: {},
        response: { clientDataJSON: b2u(cred.response.clientDataJSON), attestationObject: b2u(cred.response.attestationObject),
                    ...(cred.response.getTransports ? { transports: cred.response.getTransports() } : {}) } };
      const out = await api("enroll_finish", { credential, age_pub: pub, keyfile_b64: keyfile, ...(made ? { prf_same: b64(made) === b64(first) } : {}) });
      if (out.why === "not_synced") { put($("note"), L.notSynced); window.__box.error = "not_synced"; cred = null; continue; }
      if (!out.ok) throw out.why === "vault_down" ? notGot(out) : fail("failed");
      if (b.re) { end(L.relogged, "DONE-OK"); return; }   // 重新登记:等他包好再发她收钥匙那颗,这一屏到头、给回 Telegram 键
      put($("note"), L.enrolled); document.title = "DONE-OK";
      return toPin();
    } catch (e) {
      if (e && e.name === "NotAllowedError") { put($("note"), ""); continue; }   // 取消、没弹出来:键留着再点
      window.__box.error = String(e.message || e); if (e.out) lost(e.out); else end(L[e.why] || Face.w("failed"), "DONE-ERROR"); return;
    }
  }
}

// ── 家里人收钥匙(还是登记那条链接;他换好那一户以后):刷一次 → 把服务器递的户公钥钉进她的口令文件
//    (L6 从此认这把;服务器造不出口令文件,钉过的塞不进假户钥匙,要换得她看着警告多点一下)。
async function toPin() {
  let o = await api("pin_order", {}), first = true;     // 12-16:先直接取,有可收的就进收钥匙(一颗键刷一下);他还没换好才出那颗「他说好了再点」
  for (;;) {
    if (o.ok) return pinMode(o);
    if (o.why !== "nothing_to_pin") { lost(o); return; }
    if (!first) put($("note"), L.pinNotYet);           // 第一次不盖掉「建好了 / 已经登记过了」那句
    first = false;
    const b2 = $("go2"); put(b2, L.btnToPin); b2.hidden = false;
    await clickThen(b2);
    o = await api("pin_order", {});
  }
}

async function pinMode(o) {
  put($("code"), ""); put($("note"), ""); put($("go"), L.btnPin); $("go").disabled = false;
  await clickThen();
  await run(async () => {
    const { prf, assertion, credId } = await passkeyPrf(o); mark("get");
    if (!o.cred_ids.includes(credId)) throw new Refuse(0, 0);
    const { kf, pass } = await unlock(o, o.keyfile, { prf, credId });
    const got = {};                                                // 服务器递来的户公钥(公开的)
    for (const [slot, pub] of Object.entries(o.pubs || {})) {
      const [t, k] = slot.split("|");
      (got[t] = got[t] || {})[k] = String(pub);
    }
    const old = kf.pins || {};
    const ts = Object.keys(got).filter((t) => !old[t] || Object.keys(got[t]).some((k) => old[t][k] !== got[t][k])).sort();
    if (!ts.length) { end(L.pinAlready, "DONE-OK"); return; }
    // 12-16 不念码(他 17:05、17:13):还没钉过的户刷完直接钉。钉过的户这回有任何不同(换了、多了一把;设计审 I1)只会是他作废重来了、
    // 或有人在动手脚 —— 不自己判,写明、多一颗键她点了才换钉(锁 C5);她不点,这一批都不钉。钉过以后每次开锁 L6 只认钉的那把。
    const again = ts.some((t) => old[t]), go = $("go");
    window.__box.pinAgain = again;
    if (again && on("C5")) {
      put($("what"), L.pinAgain); put(go, L.pinSave); go.disabled = false;
      await clickThen();
    }
    const pins = { ...old };
    for (const t of ts) pins[t] = { ...got[t] };
    const out = await api("pin_finish", { assertion, tenants: ts, keyfile_b64: await sealKeyfile(pass, { ...kf, pins }) });
    if (!out.ok) throw out.why === "vault_down" ? notGot(out) : fail("failed");
    put($("what"), ""); end(L.pinDone, "DONE-OK");
  });
}

// ── #c= 他那一屏 ──
async function cutMode() {
  const o = await api("cut_order", {});
  if (o.lang === "en" && !h.get("l")) useEn();
  document.title = L.cutTitle; subTitle(L.cutTitle);
  if (!o.ok) { if (o.why === "not_enrolled") end(L.notEnrolled((o.who || []).join(L.sep)), "DONE-ERROR"); else lost(o); return; }
  if (o.keep) return keepMode(o);
  if (o.codes_only) {                                // 交过了、重开这张:刷一下,上一回没包上的补包(不再生成);没包上才留作废键
    put($("go"), L.btnCodes); await clickThen();
    await run(async () => {
      const { prf, assertion, credId } = await passkeyPrf(o);
      if (!o.owner.cred_ids.includes(credId)) throw new Refuse(0, 0);
      const { kf, pass } = await unlock(o, o.owner.keyfile, { prf, credId });
      if (!(kf.pins || {})[o.tenant] || !(kf.seen || {})[o.tenant]) throw new Refuse(0, 3);   // 只认他口令文件里那一套(B2)
      // 谁重新登记过(他 12-22 13:51 点确认):只认名单上本来就有的人换了公钥,多出来的人、多出来的把一律不看;写明是谁,他点了才包给新的那把
      const live = new Set(Object.keys(o.mine || {}).map((s) => s.split("|")[0])), now = o.now || {};
      const changed = (r) => typeof now[r.id] === "string" && now[r.id].startsWith("age1") && now[r.id] !== r.age_pub;
      const who = [...new Set(Object.entries(kf.seen).flatMap(([t, rows]) => (live.has(t) ? rows.filter(changed).map((r) => r.id) : [])))].sort();
      let kf2 = kf;
      window.__box.changed = who;
      if (who.length && on("RE")) {
        const names = who.map(up).join(L.sep);
        put($("what"), L.isThem(names)); put($("go"), L.btnIsThem(names));
        await clickThen();
        put($("what"), "");
      }
      if (who.length) kf2 = { ...kf, seen: Object.fromEntries(Object.entries(kf.seen).map(([t, rows]) => [t, rows.map((r) => (changed(r) ? { ...r, age_pub: now[r.id] } : r))])) };
      const canVoid = !!(o.void_tenants || []).length;            // 只剩封好的户:没有可作废的,没包上就叫他再点一次,不出作废键
      if (await wrapEnd(canVoid ? L.voidHint : "", wrapAll(kf2, o.mine || {})) || !canVoid) return;
      // 补包没成 → 作废重来:还没重封的户全作废;已重封的不动(那时它的人全钉过了)
      await voidFlow(async () => ({ o, kf, assertion, pass }));
    });
    return;
  }
  put($("what"), o.rows.length ? L.cutHint : L.cutSolo);      // 名单上只有他:不写「这几个人」配空名单(联测撞见 1)
  lines(o.rows.map((row) => L.row(row.id, row.keys.map((k) => L.keyName[k] || k).join(L.sep))));
  put($("go"), L.btnCut);
  await clickThen();
  put($("note"), L.working);
  await run(async () => {
    const { prf, assertion, credId } = await passkeyPrf(o); mark("get");
    if (!o.owner.cred_ids.includes(credId)) throw new Refuse(0, 0);
    const { kf, pass } = await unlock(o, o.owner.keyfile, { prf, credId });
    const keys = {}, pubs = {};
    for (const k of ["证件", "卡和私密"]) { keys[k] = await generateX25519Identity(); pubs[k] = await identityToRecipient(keys[k]); }
    const wrap = async (pub, ks) => Object.fromEntries(await Promise.all(ks.map(async (k) => [k, b64(await sealTo(pub, enc(keys[k] + "\n")))])));
    const packages = {};                                                                     // 首刷只包他自己和恢复码(先核后包):家里人那几份他全点完才包
    packages[o.owner.id] = await wrap(await identityToRecipient(kf.age), o.owner.keys);    // 锁 C2:他自己那份用口令文件里那把
    let recovery = null, recPub = kf.rec;                                                    // 恢复码公钥也只取口令文件里的,没有才生成
    if (!recPub) {
      const rsk = await generateX25519Identity(), rc = recoveryCode();
      recPub = await identityToRecipient(rsk);
      recovery = { pub: recPub, keyfile_b64: await sealKeyfile(rc, { v: 1, age: rsk, pins: { [o.tenant]: pubs } }) };
      put($("note"), L.recovery); put($("code"), rc.match(/.{4}/g).join("-")); window.__box.recovery = true;
      put($("go2"), L.copied);
      await clickThen($("go2"));
      put($("code"), "");
    }
    packages[RECOVERY] = await wrap(recPub, ["证件", "卡和私密"]);
    // 这一屏的名单(人公钥、收哪几把)跟钉一起封进他的口令文件:之后每人那一行码只从这里算,服务器改不了(修后复核 1123-1540 B2)
    const nkf = { ...kf, pins: { ...(kf.pins || {}), [o.tenant]: pubs }, rec: recPub,
                  seen: { ...(kf.seen || {}), [o.tenant]: o.rows.map((r) => ({ id: r.id, age_pub: r.age_pub, keys: r.keys })) } };
    const owner_keyfile_b64 = await sealKeyfile(pass, nkf);
    const out = await api("cut_finish", { assertion, pubs, packages, owner_keyfile_b64, kf_fp: o.kf_fp, ...(recovery ? { recovery } : {}) });
    if (!out.ok) throw out.why === "vault_down" ? notGot(recovery ? { ...out, say: L.cutDown } : out) : fail(out.why === "stale" ? "stale" : "failed");   // 整包审 I3
    const mine = { ...(o.mine || {}), ...Object.fromEntries(Object.entries(packages[o.owner.id]).map(([k, v]) => [`${o.tenant}|${k}`, v])) };
    await wrapEnd("", wrapAll(nkf, mine));       // 12-16:首刷交上就当场包给家里人(他 17:13),没成照 wrapEnd 那句;重开这张补包
  });
}

// ── 他多一条备用开法(12-23 他「这个必须要弄的呀」;稿 spare-and-relogin-v5-1223)──
// 把他现在那把口令(刷脸那一下手机算的值)原样存进通行密钥自己那一格:口令文件一个字不动,服务器什么都不多存。以后值变了,unlock 读那一格照开。
// 点一颗键、连着三下:一认(已经存过、开得了就不再写)、二写、三读回来真拿它开一次口令文件 —— 读和写不能同一下(WebAuthn 规范)。
// 开出来的顺手把他在每一户的那份包逐户解开、跟钉的核(他「我刷脸是可以打开任何一个东西的，必须要这样」)。
async function keepMode(o) {
  document.title = L.keepTitle; subTitle(L.keepTitle);
  put($("what"), L.keepWhat); put($("go"), L.btnKeep);
  await clickThen();
  put($("note"), L.keepGo); o.note = L.keepGo;
  await run(async () => {
    const file = o.owner.keyfile, spare = async (b) => (b ? openKeyfile(file, b).catch(() => null) : null);
    const a = await passkeyPrf({ ...o, lb: { read: true } });
    if (!o.owner.cred_ids.includes(a.credId)) throw new Refuse(0, 0);
    let kf = await spare(a.blob);
    window.__box.keep = kf ? "had" : "none";
    if (!kf) {
      if (!a.prf) throw fail("noPrf");
      await openKeyfile(file, a.prf);                // 开不了就停在这里:只存真开得了的那把
      const w = await passkeyPrf(again(o, a.credId, { write: a.prf }));
      if (!w.written) throw fail("keepFail");
      kf = await spare((await passkeyPrf(again(o, a.credId, { read: true }))).blob);
      if (!kf) throw fail("keepFail");
      window.__box.keep = "made";
    }
    const ok = new Set(), bad = new Set();
    for (const [slot, pkg] of Object.entries(o.mine || {})) {
      const [t, k] = slot.split("|"), d = new Decrypter(); d.addIdentity(kf.age);
      const sk = await d.decrypt(unb64(pkg), "text").catch(() => ""), pin = (kf.pins || {})[t];
      (sk && pin && (await identityToRecipient(sk.trim())) === pin[k] ? ok : bad).add(t);
    }
    window.__box.opens = [...ok].filter((t) => !bad.has(t)).sort(); window.__box.cannot = [...bad].sort();
    const out = await api("keep_done", { tenants: window.__box.opens });
    if (!out.ok) throw out.why === "vault_down" ? notGot(out) : fail("failed");
    put($("what"), "");
    if (bad.size) return end(L.keepBad([...bad].map(up).join(L.sep)), "DONE-ERROR");
    end(L.keepDone, "DONE-OK", L.keepDone);
  });
}

// 作废重来:还没重封的户全作废;已重封的不动(那时它的人全钉过了)
async function voidFlow(getCtx) {
  const b2 = $("go2"); put(b2, L.btnVoid); b2.hidden = false;
  await clickThen(b2);
  const { o, kf, assertion, pass } = await getCtx();
  const vt = (o.void_tenants || []).filter((t) => (kf.pins || {})[t]);
  if (!vt.length) { put($("what"), ""); end(L.voidNone, "DONE-ERROR"); return; }
  const pins = { ...(kf.pins || {}) }, seen = { ...(kf.seen || {}) };
  for (const t of vt) { delete pins[t]; delete seen[t]; }
  const out = await api("cut_void", { assertion, tenants: vt, kf_fp: o.kf_fp,
    owner_keyfile_b64: await sealKeyfile(pass, { ...kf, pins, seen }) });
  if (!out.ok) throw out.why === "vault_down" ? notGot(out) : fail("failed");
  lines([]); put($("what"), ""); window.__box.voided = vt; end(L.voided(vt.length), "DONE-OK", L.voided(vt.length));
}

async function main() {
  document.title = L.title;
  put($("title"), L.title);
  // 锁 5:在 Telegram 自带浏览器里(不是安卓)跳一次 Safari —— 那里建不了 / 用不了通行密钥(真机 NotAllowedError)。
  // 照线上开盒页 k.js:103-120:sessionStorage 记跳过一次,重载不再跳只教一句;切走就把自己关掉。小程序 openLink 出来的不在这里,照他默认浏览器开
  const inTg = !!window.TelegramWebviewProxy, android = /Android/i.test(navigator.userAgent || "");
  if (on("L5") && MODE && inTg && !android) {
    const key = "bj:" + RAW; let again = false;
    try { again = sessionStorage.getItem(key) === "1"; sessionStorage.setItem(key, "1"); } catch (e) { /* 无痕模式 */ }
    put($("note"), L.toSafari);
    document.addEventListener("visibilitychange", () => { if (document.hidden) setTimeout(() => window.close(), 50); });
    const slow = () => put($("note"), L.toSafariSlow);
    document.title = "JUMP";
    if (again) return slow();
    setTimeout(slow, 1500);
    location.href = "x-safari-" + location.origin + location.pathname + "#" + RAW + "&j=1";
    return;
  }
  const modes = { u: openMode, e: enrollMode, c: cutMode, s: stampMode, v: viewMode };
  if (!modes[MODE]) { end(Face.w("used"), "DONE-ERROR"); return; }
  if (!window.PublicKeyCredential || !navigator.credentials) { end(Face.w("noPasskey"), "DONE-ERROR"); return; }
  await modes[MODE]();
}

// 「安全盒 · 补章」这类带副标题的:主标题一行大字,副标题第二行小字(整包审 I2:不然大字把副标题折断;只管长相)
function subTitle(t) { const [a, b] = String(t).split(" · "); put($("title"), b ? a.replace(/ /g, "\u00a0") + "\n" + b : a); $("title").classList.toggle("sub", !!b); }   // 大字那行(Safe Box)不折:折了第二个词落到小字行

main();
