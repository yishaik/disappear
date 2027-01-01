export const DATA_BROKERS = [
  {"id":"whitepages","serviceName":"Whitepages","domain":"whitepages.com","category":"broker","severity":"high","exposedData":["Full Name","Home Address","Phone Numbers","Relatives"],"deleteUrl":"https://www.whitepages.com/suppression-requests","privacyEmail":"privacy@whitepages.com","description":"Major US people-search directory aggregating addresses, phone records, and background profiles."},
  {"id":"spokeo","serviceName":"Spokeo","domain":"spokeo.com","category":"broker","severity":"high","exposedData":["Email","Phone Numbers","Address History","Social Profiles"],"deleteUrl":"https://www.spokeo.com/optout","privacyEmail":"privacy@spokeo.com","description":"People search aggregator indexing social profiles, public records, and contact history."},
  {"id":"beenverified","serviceName":"BeenVerified","domain":"beenverified.com","category":"broker","severity":"high","exposedData":["Full Name","Email","Phone Numbers","Address History"],"deleteUrl":"https://www.beenverified.com/app/optout/search","privacyEmail":"privacy@beenverified.com","description":"Background check and people-finder service that also feeds subsidiary broker sites."},
  {"id":"truepeoplesearch","serviceName":"TruePeopleSearch","domain":"truepeoplesearch.com","category":"broker","severity":"high","exposedData":["Phone Numbers","Current Address","Email Addresses","Associates"],"deleteUrl":"https://www.truepeoplesearch.com/removal","privacyEmail":"support@truepeoplesearch.com","description":"Free public people-search engine exposing current and past addresses and phone numbers."},
  {"id":"fastpeoplesearch","serviceName":"FastPeopleSearch","domain":"fastpeoplesearch.com","category":"broker","severity":"high","exposedData":["Home Address","Phone Numbers","Relatives"],"deleteUrl":"https://www.fastpeoplesearch.com/removal","privacyEmail":"support@fastpeoplesearch.com","description":"High-visibility free directory publishing residential addresses and phone numbers."},
  {"id":"intelius","serviceName":"Intelius","domain":"intelius.com","category":"broker","severity":"high","exposedData":["Full Name","Address History","Phone Numbers","Public Records"],"deleteUrl":"https://suppression.peopleconnect.us/login","privacyEmail":"privacy@peopleconnect.us","description":"PeopleConnect network broker (also covers TruthFinder and Instant Checkmate)."},
  {"id":"radaris","serviceName":"Radaris","domain":"radaris.com","category":"broker","severity":"high","exposedData":["Full Name","Email","Address","Employment","Social Links"],"deleteUrl":"https://radaris.com/control-privacy","privacyEmail":"","description":"Public records dossier builder (portal-only opt-out; no public privacy email)."},
  {"id":"lexisnexis","serviceName":"LexisNexis","domain":"lexisnexis.com","category":"broker","severity":"high","exposedData":["Identity Graph","Property Records","Address History","Public Filings"],"deleteUrl":"https://optout.lexisnexis.com/","privacyEmail":"privacy@lexisnexis.com","description":"Enterprise data broker supplying consumer risk, identity, and public-record profiles."},
  {"id":"acxiom","serviceName":"Acxiom","domain":"acxiom.com","category":"broker","severity":"medium","exposedData":["Marketing Profile","Demographics","Purchase Behavior","Email"],"deleteUrl":"https://www.acxiom.com/optout/","privacyEmail":"privacy@acxiom.com","description":"Large marketing data broker aggregating consumer demographics and ad-targeting profiles."},
  {"id":"peoplefinders","serviceName":"PeopleFinders","domain":"peoplefinders.com","category":"broker","severity":"medium","exposedData":["Full Name","Address","Phone Numbers","Age"],"deleteUrl":"https://www.peoplefinders.com/opt-out","privacyEmail":"privacy@peoplefinders.com","description":"Consumer directory listing residential addresses, phone numbers, and known relatives."},
  {"id":"mylife","serviceName":"MyLife","domain":"mylife.com","category":"broker","severity":"medium","exposedData":["Reputation Profile","Address","Age","Work History"],"deleteUrl":"https://www.mylife.com/ccpa/index.pubview","privacyEmail":"privacy@mylife.com","description":"Public background profile site publishing automated reputation summaries."},
  {"id":"peekyou","serviceName":"PeekYou","domain":"peekyou.com","category":"broker","severity":"medium","exposedData":["Social Profiles","Usernames","Web Mentions","Location"],"deleteUrl":"https://www.peekyou.com/about/contact/optout/","privacyEmail":"support@atlas.net","description":"Web-crawling people search engine linking usernames, social accounts, and real names."},
];

export const SERVICE_DIRECTORY = {
  "adobe": {"domain":"adobe.com","deleteUrl":"https://account.adobe.com/privacy","privacyEmail":"dpo@adobe.com"},
  "linkedin": {"domain":"linkedin.com","deleteUrl":"https://www.linkedin.com/mypreferences/d/close-account","privacyEmail":"privacy@linkedin.com"},
  "canva": {"domain":"canva.com","deleteUrl":"https://www.canva.com/settings/your-account","privacyEmail":"privacy@canva.com"},
  "dropbox": {"domain":"dropbox.com","deleteUrl":"https://www.dropbox.com/account/delete","privacyEmail":"privacy@dropbox.com"},
  "trello": {"domain":"trello.com","deleteUrl":"https://id.atlassian.com/manage-profile/account-preferences","privacyEmail":"privacy@atlassian.com"},
  "myfitnesspal": {"domain":"myfitnesspal.com","deleteUrl":"https://www.myfitnesspal.com/account/delete-account","privacyEmail":"privacy@myfitnesspal.com"},
  "ticketmaster": {"domain":"ticketmaster.com","deleteUrl":"https://privacyportal.onetrust.com/webform/ba6f9c5b-dda5-43bd-bac4-4e06afccd928/186b86ff-2643-4796-b67d-bb4c52f917d9","privacyEmail":"privacy@ticketmaster.com","note":"Official Ticketmaster OneTrust Privacy Request Portal."},
  "23andme": {"domain":"23andme.com","deleteUrl":"https://you.23andme.com/user/delete/","privacyEmail":"privacy@23andme.com"},
  "lastpass": {"domain":"lastpass.com","deleteUrl":"https://lastpass.com/delete_account.php","privacyEmail":"privacy@lastpass.com"},
  "twitter": {"domain":"x.com","deleteUrl":"https://x.com/settings/deactivate","privacyEmail":"dpo@x.com"},
  "facebook": {"domain":"facebook.com","deleteUrl":"https://accountscenter.facebook.com/personal_info/account_ownership_and_control","privacyEmail":"datarequests@support.facebook.com"},
  "yahoo": {"domain":"yahoo.com","deleteUrl":"https://edit.yahoo.com/config/delete_user","privacyEmail":"privacy@yahooinc.com"},
  "zynga": {"domain":"zynga.com","deleteUrl":"https://privacy.zynga.com/portal/","privacyEmail":"privacy@zynga.com","note":"Official Zynga Personal Data Request Portal."},
  "deezer": {"domain":"deezer.com","deleteUrl":"https://www.deezer.com/account/delete","privacyEmail":"dpo@deezer.com"},
  "wattpad": {"domain":"wattpad.com","deleteUrl":"https://www.wattpad.com/settings","privacyEmail":"privacy@wattpad.com"},
  "gravatar": {"domain":"gravatar.com","deleteUrl":"https://wordpress.com/me/account/close","privacyEmail":"","note":"Automattic / WordPress.com handles deletion via account portal."},
  "patreon": {"domain":"patreon.com","deleteUrl":"https://privacy.patreon.com/","privacyEmail":"privacy@patreon.com"},
  "disqus": {"domain":"disqus.com","deleteUrl":"https://disqus.com/home/settings/account/","privacyEmail":"privacy@disqus.com"},
  "chegg": {"domain":"chegg.com","deleteUrl":"https://www.chegg.com/my/account","privacyEmail":"privacy@chegg.com"},
  "duolingo": {"domain":"duolingo.com","deleteUrl":"https://drive-thru.duolingo.com/","privacyEmail":"privacy@duolingo.com"},
  "stockx": {"domain":"stockx.com","deleteUrl":"https://stockx.com/help/articles/how-do-i-delete-or-deactivate-my-account","privacyEmail":"privacy@stockx.com","note":"Links directly to the StockX Trust Center deletion request flow."},
  "evite": {"domain":"evite.com","deleteUrl":"https://www.evite.com/settings","privacyEmail":"privacy@evite.com"},
  "imgur": {"domain":"imgur.com","deleteUrl":"https://imgur.com/account/settings/account","privacyEmail":"privacy@imgur.com"},
  "dailymotion": {"domain":"dailymotion.com","deleteUrl":"https://www.dailymotion.com/settings/account","privacyEmail":"dpo@dailymotion.com"},
  "bitly": {"domain":"bitly.com","deleteUrl":"https://app.bitly.com/settings/profile/","privacyEmail":"privacy@bitly.com"},
  "unsplash": {"domain":"unsplash.com","deleteUrl":"https://unsplash.com/account/close","privacyEmail":"privacy@unsplash.com"},
  "tumblr": {"domain":"tumblr.com","deleteUrl":"https://www.tumblr.com/settings/account","privacyEmail":"privacy@tumblr.com"},
  "myspace": {"domain":"myspace.com","deleteUrl":"https://myspace.com/settings/account","privacyEmail":"privacy@myspace.com"},
  "quora": {"domain":"quora.com","deleteUrl":"https://www.quora.com/settings/privacy","privacyEmail":"privacy@quora.com"},
  "pinterest": {"domain":"pinterest.com","deleteUrl":"https://www.pinterest.com/settings/account-settings/","privacyEmail":"privacy-support@pinterest.com"},
  "reddit": {"domain":"reddit.com","deleteUrl":"https://www.reddit.com/settings/account","privacyEmail":"redditdatarequests@reddit.com"},
  "spotify": {"domain":"spotify.com","deleteUrl":"https://www.spotify.com/account/close/","privacyEmail":"privacy@spotify.com"},
  "notion": {"domain":"notion.so","deleteUrl":"https://www.notion.so/my-account","privacyEmail":"privacy@makenotion.com"},
  "figma": {"domain":"figma.com","deleteUrl":"https://www.figma.com/settings","privacyEmail":"privacy@figma.com"},
  "slack": {"domain":"slack.com","deleteUrl":"https://my.slack.com/account/settings","privacyEmail":"privacy@slack.com"},
  "zoom": {"domain":"zoom.us","deleteUrl":"https://zoom.us/account","privacyEmail":"privacy@zoom.us"},
  "github": {"domain":"github.com","deleteUrl":"https://github.com/settings/admin","privacyEmail":"privacy@github.com"},
  "doordash": {"domain":"doordash.com","deleteUrl":"https://help.doordash.com/consumers/s/article/How-to-deactivate-your-DoorDash-Account","privacyEmail":"privacy@doordash.com"},
  "cargurus": {"domain":"cargurus.com","deleteUrl":"https://www.cargurus.com/about/contact-us","privacyEmail":"privacy@cargurus.com","note":"Select 'I'd like to delete my CarGurus account' on the contact form or email privacy@cargurus.com."},
  "underarmour": {"domain":"underarmour.com","deleteUrl":"https://privacy.underarmour.com/s/article/Privacy-Rights-Request-Form?language=en_US","privacyEmail":"","note":"Handles deletion via Under Armour Privacy Rights Request Form."},
  "madisonsquaregardensports": {"domain":"msgsports.com","deleteUrl":"https://www.msgknicks.com/","privacyEmail":"privacy@msg.com","note":"Email privacy@msg.com or use 'Your Privacy Choices' footer opt-out."},
  "parkmobile": {"domain":"parkmobile.io","deleteUrl":"https://privacyportal.onetrust.com/webform/27d9029b-6fdd-4c36-8971-2cf0c03cd05f/f7639b9a-0290-4916-b6b9-4088928e634e","privacyEmail":"legal@parkmobile.io","note":"Official OneTrust deletion webform & legal@parkmobile.io."},
  "myheritage": {"domain":"myheritage.com","deleteUrl":"https://www.myheritage.com/account/delete","privacyEmail":"privacy@myheritage.com"},
  "bonobos": {"domain":"bonobos.com","deleteUrl":"https://privacyportal.onetrust.com/webform/83bf58be-a7d0-4345-95ff-09f10be63f06/77a4a6c6-8ab0-48b2-a8cd-901919a8938a","privacyEmail":"","note":"Official Bonobos Information Management Center (OneTrust DSAR webform; no privacy@ email)."},
  "houzz": {"domain":"houzz.com","deleteUrl":"https://www.houzz.com/editProfile","privacyEmail":"privacy@houzz.com","note":"Go to Account Settings → Privacy Choices → Delete My Houzz Account, or email privacy@houzz.com."},
  "luminpdf": {"domain":"luminpdf.com","deleteUrl":"https://app.luminpdf.com/","privacyEmail":"support@luminpdf.com","note":"Email support@luminpdf.com for GDPR/CCPA erasure or close inside app settings."},
  "promo": {"domain":"promo.com","deleteUrl":"https://promo.com/","privacyEmail":"support@promo.com","note":"Email support@promo.com for account erasure."},
  "luxottica": {"domain":"luxottica.com","deleteUrl":"https://www.essilorluxottica.com/en/contacts/","privacyEmail":"privacy@essilorluxottica.com","note":"Email privacy@essilorluxottica.com specifying your country and brand."},
  "8tracks": {"domain":"8tracks.com","deleteUrl":"https://8tracks.com/settings/account","privacyEmail":"","note":"Account deletion handled via 8tracks account settings."},
  "drizly": {"domain":"drizly.com","deleteUrl":"https://help.uber.com/riders/article/submit-a-privacy-inquiry?nodeId=489292a2-27ce-42f5-9a47-d4dd017559fd","privacyEmail":"","note":"Shut down in 2024 — Uber handles Drizly deletion requests via its web privacy portal only."},
  "streeteasy": {"domain":"streeteasy.com","deleteUrl":"https://privacy.zillowgroup.com/","privacyEmail":"privacy@zillowgroup.com","note":"Owned by Zillow Group"},
  "adidas": {"domain":"adidas.com","deleteUrl":"https://www.adidas.com/us/help/us-adidas-runtastic/how-do-i-delete-my-adidas-andor-runtastic-accounts","privacyEmail":"DataProtection@adidas.com","note":"Settings → Manage account → Delete my Data and account, or email DataProtection@adidas.com."},
  "viator": {"domain":"viator.com","deleteUrl":"https://privacyportal.onetrust.com/webform/da774af3-e615-4e8c-8a28-3d13e98367c5/eec32c7b-1a9d-44ae-b04f-7bdaf6c4ee2c","privacyEmail":"privacy@viator.com","note":"Official Viator OneTrust Privacy Request Form."},
  "getyourguide": {"domain":"getyourguide.com","deleteUrl":"https://www.getyourguide.com/contact/","privacyEmail":"privacy@getyourguide.com","note":"Use Contact Form under 'Delete account' or email privacy@getyourguide.com."},
  "booking": {"domain":"booking.com","deleteUrl":"https://www.booking.com/content/dsar.html","privacyEmail":"dataprotectionoffice@booking.com","note":"Official Booking.com Data Subject Request form (or Account → Security settings → Delete account)."},
};

export const COMBO_LIST_DUMPS = new Set(["cit0day","exploitin","collection1","collection2","14billionrecords","nazapi","antipublic","comb","stealerlogs","alientxtbase","breachcompilation","onliner","verificationsio"]);

export function isComboListBreach(serviceName = "") {
  const norm = String(serviceName || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  return COMBO_LIST_DUMPS.has(norm) || /(combo|stealer|billionrecords|collection\d|exploitin|cit0day|antipublic|nazapi)/.test(norm);
}

export function enrichServiceInfo(serviceName = "", rawDomain = "") {
  if (isComboListBreach(serviceName)) return { domain: "", deleteUrl: "", privacyEmail: "", privacyEmailVerified: false, removalChannel: "combo_list", isComboList: true, note: "Credential stuffing / combo-list compilation — not a single company you can email. Rotate any reused password." };
  const key = String(serviceName || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  const normDomain = String(rawDomain || "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/:\d+$/, "").replace(/^www\./, "");
  const entries = [...DATA_BROKERS, ...Object.values(SERVICE_DIRECTORY)];
  const exactDomain = normDomain || (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(serviceName) ? serviceName.toLowerCase() : '');
  const matched = exactDomain
    ? entries.find((entry) => entry.domain === exactDomain)
    : DATA_BROKERS.find((b) => b.id === key) || (Object.hasOwn(SERVICE_DIRECTORY, key) ? SERVICE_DIRECTORY[key] : null);
  const privacyEmail = matched?.privacyEmail || '';
  return {
    domain: matched?.domain || normDomain,
    deleteUrl: matched?.deleteUrl || '',
    privacyEmail, privacyEmailVerified: false, contactSource: matched ? 'local_directory' : 'unknown',
    removalChannel: privacyEmail ? 'email_and_portal' : 'portal_only',
    isComboList: false, note: matched?.note || 'Check the current official privacy page before disclosing any personal information.',
  };
}

export function classifySeverity(exposedData = []) {
  const joined = exposedData.join(" ").toLowerCase();
  if (/password|ssn|social security|credit card|bank|financial|passport|driver|gov|biometric|dna|secret/.test(joined)) return "high";
  if (/phone|address|dob|birth|ip address|location|private/.test(joined.replace(/email\s+address(?:es)?/g, "email"))) return "medium";
  return "low";
}

const isRealDate = (d) => Boolean(d) && String(d).toLowerCase() !== "unknown";

export function dedupeBreachesByDomain(breaches = []) {
  const sevRank = { high: 0, medium: 1, low: 2 };
  const byKey = new Map();
  for (const b of breaches) {
    const dedupeKey = !b.isComboList && b.domain ? `dom:${b.domain.toLowerCase()}` : `name:${String(b.serviceName || "").toLowerCase()}`;
    const cur = byKey.get(dedupeKey);
    if (!cur) byKey.set(dedupeKey, { ...b, exposedData: Array.from(new Set(b.exposedData || [])) });
    else {
      cur.exposedData = Array.from(new Set([...(cur.exposedData || []), ...(b.exposedData || [])])).slice(0, 12);
      if ((sevRank[b.severity] ?? 2) < (sevRank[cur.severity] ?? 2)) cur.severity = b.severity;
      if (isRealDate(b.breachDate) && (!isRealDate(cur.breachDate) || String(b.breachDate) > String(cur.breachDate))) cur.breachDate = b.breachDate;
      if (b.serviceName && b.serviceName.length < cur.serviceName.length) cur.serviceName = b.serviceName;
    }
  }
  return Array.from(byKey.values()).sort((a, b) => {
    if (Boolean(a.isComboList) !== Boolean(b.isComboList)) return a.isComboList ? 1 : -1;
    const sevDiff = (sevRank[a.severity] ?? 2) - (sevRank[b.severity] ?? 2);
    if (sevDiff !== 0) return sevDiff;
    const da = isRealDate(a.breachDate) ? String(a.breachDate) : "";
    const db = isRealDate(b.breachDate) ? String(b.breachDate) : "";
    return db.localeCompare(da);
  });
}
