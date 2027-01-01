// 开盒页的近路(ALB-5077,他 01-02 08:40「安全盒现在这个网站很慢」):familykeybox.com/box/* → 安全盒 /box/*,只转开盒、付款用的那六口,不看不存不记。
// 为什么有它:安全盒在芬兰,手机直连光查地址、建连接、握手就要三四个来回,每个约 0.34 秒。有了它,手机只跟近处的 Cloudflare 握手(开页时已经握好),
// 这一段固定跑在芬兰旁边(wrangler.jsonc 的 placement),中间走骨干网,一问一答只剩一个来回。
// 经过这里的:密文、公钥、刷脸签名、通行密钥编号、单号、补章口令(一次性,开不了锁),和页上印的那些字:这一单要的、同类一起交的、顺手盖章的各是谁的哪一样(私密格带「这是什么」那句)、几点存的、拿去干什么(打电话的带对方号码,付款的带站名、金额、卡尾四位)、交给哪台。
// 没有证件号、整张卡号、密码、照片,也没有开得了锁的东西;
// 看证件(回原图)、登记、换盒不走这里。页本身由同一个 Cloudflare 号发,它本来就能改页。
// Box-Via 是给页认的记号,只有真是安全盒回的(带它那格跨站头)才盖:没有它(出错页、没发上来、后面那段断了)页就改直连。env.VAULT 在 wrangler.jsonc 的 vars。
export default {
  async fetch(req, env) {
    const u = new URL(req.url);
    if (!/^\/box\/(order|item|put|stamp|deliver|cancel)$/.test(u.pathname) || !["GET", "POST"].includes(req.method)) return new Response("not found", { status: 404 });
    const headers = { "Content-Type": "text/plain" }, auth = req.headers.get("Authorization");   // 补章口令那一格照带
    if (auth) headers.Authorization = auth;
    const r = await fetch(env.VAULT + u.pathname + u.search, { method: req.method, headers, redirect: "manual",
      ...(req.method === "POST" ? { body: req.body, duplex: "half" } : {}) });
    return new Response(r.body, { status: r.status, headers: { "Content-Type": r.headers.get("Content-Type") || "application/octet-stream",
      "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...(r.headers.get("Access-Control-Allow-Origin") ? { "Box-Via": "1" } : {}) } });
  },
};
