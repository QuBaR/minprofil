# Säkerhetsåtgärder - Motiveringar

Detta dokument motiverar de säkerhetsåtgärder som gjorts i MinProfil-applikationen.

## Brist 1: SQL-injektion i inloggningen

**Vad var problemet och vilken OWASP-kategori tillhör det?**
Login-metoden i `Data/AppDatabase.cs` använde strängkonkatenering för att bygga SQL-frågan, där användarinmatning (användarnamn och lösenord) direkt slogs ihop med SQL-koden. Detta är en A03:2021 - Injection-sårbarhet enligt OWASP Top 10. En angripare kunde injicera SQL-kod genom att skriva t.ex. `' OR '1'='1' --` som användarnamn och därmed logga in utan giltigt lösenord.

**Vilken åtgärd valde du?**
Jag ersatte strängkonkatenering med parametriserade frågor. Användarinmatning skickas nu som separata parametrar (`$username` och `$password`) istället för att blandas in i SQL-strängen.

**Varför passar just den åtgärden i den här koden?**
Parametriserade frågor är den rekommenderade lösningen för alla SQL-databasanrop där användarinmatning ingår. I SQLite (som MinProfil använder) sköter databasen själv escape-ning och validering av parametervärdena, vilket gör att de aldrig kan tolkas som SQL-kod. Lösningen kräver minimal förändring av existerande kod och påverkar inte applikationens funktionalitet för legitima användare.

**Vilket alternativ övervägde du och valde bort och varför?**
Ett alternativ hade varit att försöka "sanera" inmatningen genom att filtrera bort specialtecken som apostrofer. Detta är dock en osäker metod eftersom det är lätt att missa varianter av attacken, och det hindrar dessutom legitima användare med namn som "O'Brien" att använda systemet. Parametriserade frågor löser båda problemen samtidigt, vilket är anledningen till att de är industristandard.

---

## Brist 2 & 3: Stored XSS i profiltexten

**Vad var problemet och vilken OWASP-kategori tillhör det?**
Presentationstexten renderades som rå HTML med `@((MarkupString)...)` i både `Profile.razor` och `Members.razor`. Detta tillhör A03:2021 - Injection (XSS) i OWASP Top 10. En användare kunde spara skadlig JavaScript-kod i sin presentation, t.ex. `<script>alert(document.cookie)</script>`, som sedan kördes i webbläsaren hos alla som besökte profilen eller medlemssidan. Detta är en Stored XSS-attack som är särskilt farlig eftersom den sprids till alla besökare utan att de behöver klicka på någon länk.

**Vilken åtgärd valde du?**
Jag tog bort `(MarkupString)` och lät Blazor rendera värdet som vanlig text med bara `@user.Presentation` respektive `@member.Presentation`. Detta gör att Blazor automatiskt escape:ar alla HTML-tecken.

**Varför passar just den åtgärden i den här koden?**
Blazor har inbyggd säkerhet som automatiskt escape:ar all textutmatning, vilket innebär att `<script>` blir till `&lt;script&gt;` och därmed visas som text istället för att exekveras. Detta är den enklaste och säkraste lösningen när användarna inte behöver riktig HTML-formatering i sina presentationer. Baserat på applikationens syfte (en enkel profiltextfunktion) är ren text tillräckligt.

**Vilket alternativ övervägde du och valde bort och varför?**
Ett alternativ hade varit att använda ett HTML-saneringsbibliotek som HtmlSanitizer som tillåter vissa säkra HTML-taggar (t.ex. `<b>`, `<i>`, `<p>`) men filtrerar bort farliga element som `<script>`. Detta hade varit rätt val om produktägaren faktiskt vill att användarna ska kunna formatera sin text. Men eftersom inga sådana krav finns och det tillför komplexitet och en extra dependency, valde jag den enklaste säkra lösningen: ren text. Om HTML-formatering önskas senare kan HtmlSanitizer läggas till då.

---

## Brist 3: Osäkra sessionscookies

**Vad var problemet och vilken OWASP-kategori tillhör det?**
Sessionscookien sattes utan säkerhetsflaggor, vilket tillhör A04:2021 - Insecure Design och A05:2021 - Security Misconfiguration i OWASP Top 10. Utan `HttpOnly` kunde JavaScript läsa cookien (vilket gör XSS-attacker värre), utan `Secure` skickas cookien över okrypterade HTTP-anslutningar, och utan `SameSite` kan cookien skickas med requests från andra webbplatser (CSRF-attacker).

**Vilken åtgärd valde du?**
Jag lade till `CookieOptions` när cookien skapas i `Program.cs` med tre flaggor: `HttpOnly = true`, `Secure = true` och `SameSite = SameSiteMode.Strict`.

**Varför passar just den åtgärden i den här koden?**
Dessa tre flaggor är best practice för sessionscookies. `HttpOnly` förhindrar att XSS-attacker (som vi just åtgärdade) kan stjäla sessionstokens via JavaScript. `Secure` säkerställer att cookien bara skickas över HTTPS, vilket skyddar mot man-in-the-middle-attacker. `SameSite=Strict` förhindrar att sessionen skickas med requests från andra webbplatser, vilket blockerar CSRF-attacker. Detta är standardkonfiguration för moderna webbapplikationer och kräver ingen annan kodändring.

**Vilket alternativ övervägde du och valde bort och varför?**
Ett alternativ till `SameSite=Strict` är `SameSite=Lax`, som tillåter cookien att skickas vid top-level navigeringar (t.ex. om användaren klickar på en länk från en annan sajt). `Lax` kan behövas om applikationen har externa inloggningsflöden eller liknande. Men MinProfil har ingen sådan funktionalitet, och `Strict` ger bättre skydd, så det är rätt val här. Angående `Secure`-flaggan: i development över HTTP kan den ge problem, men då får man hantera det i konfigurationen snarare än att göra avkall på säkerheten i produktionskoden.

---

## Brist 4: Sessionen invalideras inte vid utloggning

**Vad var problemet och vilken OWASP-kategori tillhör det?**
När användaren loggade ut togs bara cookien bort i webbläsaren, men sessionen fanns kvar i `SessionStore` på servern. Detta tillhör A07:2021 - Identification and Authentication Failures i OWASP Top 10. En angripare som fått tag på sessionstokens (t.ex. via XSS före åtgärden, eller genom att se över axeln) kunde spara den och återanvända den även efter att användaren loggat ut.

**Vilken åtgärd valde du?**
Jag lade till kod i utloggnings-endpointen som hämtar sessionstokens från cookien och anropar `sessions.Invalidate(token)` innan cookien raderas.

**Varför passar just den åtgärden i den här koden?**
`SessionStore` har redan en `Invalidate`-metod som tar bort sessionen från serversidans dictionary. Genom att anropa den vid utloggning ser vi till att tokens inte kan återanvändas. Detta är standardpraktik för sessionshantering: både klient och server måste rensa sin respektive del. Nu är sessionen helt ogiltig efter utloggning, oavsett om någon har kopierat tokens.

**Vilket alternativ övervägde du och valde bort och varför?**
Ett mer avancerat alternativ hade varit att lägga till session timeout, där sessioner automatiskt blir ogiltiga efter en viss tid även utan utloggning. Det kan implementeras genom att spara en timestamp vid skapande och kontrollera den vid varje request. Detta är bra säkerhetspraxis, särskilt för känsliga system, men det var inte en del av övningens fyra brister. Om detta skulle läggas till skulle man kunna använda en sliding expiration (förlängs vid användning) eller absolute expiration (giltig i X minuter oavsett aktivitet). För en framtida förbättring rekommenderar jag sliding expiration på 30-60 minuter.

---

## Sammanfattning

Alla fyra brister är nu åtgärdade enligt OWASP:s rekommendationer:
1. ✅ SQL-injektion fixad med parametriserade frågor
2. ✅ Stored XSS fixad genom automatisk escape-ning i Blazor
3. ✅ Osäkra cookies fixade med HttpOnly, Secure och SameSite-flaggor
4. ✅ Session-invalidering implementerad vid utloggning

Varje åtgärd följer branschens best practices och är den minst invasiva lösningen som ger maximal säkerhet.
