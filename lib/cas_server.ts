import * as querystring from "querystring";
import express from 'express'
import type { NextFunction, Request, Response } from 'express'
// express-session type augmentation
import session from "express-session";
import type { SessionData } from "express-session";
import range from "ip-range-check";

import * as cond_no_otp from "./cond_no_otp.ts";
import * as h from "./helpers.ts"
import conf from "../conf.ts";
import type { my_session, MyRequest, req_allowed_conds, SessionsCollection, ticket_info, v2_response } from "../types.ts";
import type { CasValidateRequest, LoginRequest } from "../types.ts";
import { Collection } from "mongodb";


export const hooks = {
    before_save_allowed_ticket: [] as ((req: LoginRequest, ticket_info: ticket_info) => void)[],
    after_validate_ticket: [] as ((req: CasValidateRequest, ticket_info: ticket_info, ticket: string, service: string) => Promise<void>)[],
}

const html_remove_ticket_script = `<script>
window.history.replaceState({}, null, location.href.replace(/[?&]ticket=.*/, ''))
</script>`
const validateErrorXml = `<cas:serviceResponse xmlns:cas='http://www.yale.edu/tp/cas'>
<cas:authenticationFailure code="INVALID_TICKET">
</cas:authenticationFailure>
</cas:serviceResponse>`;

const simplify_service_url = (service: string) => (
    service
        .replace(/(%|%25)3A/g, ':')
        .replace(/(%|%25)2F/g, '/')
)

// removing ";jsessionid=..." is not clearly defined in CAS protocol specification, but it is needed!
// (cf "AbstractServiceFactory.cleanupUrl" in Jasig/Apereo CAS, or DefaultServiceComparator.java in Shibboleth IDP)
const cleanup_service_url = (service: string) => (
    service.replace(/;jsession[^?]*/, '')
)

const is_service_matching = h.is_service_matching

const is_service_allowed = (service: string) => (
    is_service_matching(conf.allowed_services, service)
)

const remove_query_params = (url: string) => (
    url.replace(/[?].*/, '')
)

const ourUrl = (query: { service: string, renew?: string, ask?: string, ticket?: string, pgtUrl?: string }, addServiceHashtoPath?: boolean | 'with_query_params') => (
    // ensure CAS tracks all the tickets
    // By default, Apereo CAS only keeps the latest ticket for each "normalized" service
    // Normalization is : removing the query string and everything after a semi-colon. Cf normalizePath in https://github.com/apereo/cas/blob/6.6.x/core/cas-server-core-tickets-api/src/main/java/org/apereo/cas/ticket/DefaultServiceTicketSessionTrackingPolicy.java
    // Solution: add a hash of the service in the URL passed to "cas server validating password". Eg: /otp/login-c9d23612e339232cef13c6dd33571277?service=...
    conf.our_base_url + '/login' + (addServiceHashtoPath && query.service ? '-' + (
        h.md5(addServiceHashtoPath === 'with_query_params' ? query.service : remove_query_params(query.service))
    ) : '') + '?' + querystring.stringify(query)
)

function fetchApi(uri: string, opts: RequestInit = {}) {
    return fetch(conf.api_url_internal + uri, {
        headers: { Authorization: "Bearer " + conf.api_password },
        ...opts,
    })
}

const fetchFromCas = (path: string, params: querystring.ParsedUrlQuery) => (
    fetch(conf.cas_server_validating_password_base_url_internal + path + "?" + querystring.stringify(params), { 
        signal: AbortSignal.timeout(conf.ticket_validity_seconds * 1000), // no need to wait for a very slow answer since ticket will be invalid anyway
    })
)

async function verifyOtp(uid: string, otp: string): Promise<string> {
    console.log('verifyOtp', uid, otp)
    const response = await fetchApi('protected/users/' + uid + '/' + otp + '/', {
        method: 'POST',
    })
    const body = await response.text()
    let infos : { method?: string, code: 'Ok'|'Error'} | undefined
    try {
        infos = JSON.parse(body)
    } catch (err) {
        console.error("verifyOtp failed. esup-otp-api responded invalid JSON", response.status, body)
       throw "Problème technique, veuillez ré-essayer plus tard."
    }
    if (infos && infos.code === 'Ok') return infos.method
    if (infos && infos.code === 'Error') throw "Le code est invalide."
    console.error("verifyOtp failed. esup-otp-api responded", response.status, infos)
    throw "Problème technique, veuillez ré-essayer plus tard."
}

async function casv1_validate_ticket(service: string, ticket: string, addServiceHashtoPath: boolean | 'with_query_params'): Promise<{ uid: string, raw_response: string}> {
    const params = { service: ourUrl({ service }, addServiceHashtoPath) + '&auth_checked', ticket }
    const response = await fetchFromCas('/validate', params)
    if (response.ok) {
        const body = await response.text();
        const [l1, l2] = body.split("\n")
        if (l1 === 'yes') return { uid: l2, raw_response: body }
        if (l2 === 'no') throw { msg: "error" }
    }
    throw { msg: "Problème technique, veuillez ré-essayer plus tard." }
}
async function casv2_validate_ticket(service: string, ticket: string, addServiceHashtoPath: boolean | 'with_query_params', pgtUrl?: string): Promise<v2_response> {
    const params = { service: ourUrl({ service }, addServiceHashtoPath) + '&auth_checked', ticket, pgtUrl }
    const response = await fetchFromCas('/serviceValidate', params)
    if (response.ok) {
        const body = await response.text();
        const m = body.match(/<cas:authenticationSuccess>/) && body.match(/<cas:user>(.*?)<\/cas:user>/)
        if (m) return { uid: h.decodeEntities(m[1]), raw_response: body }
        const err = body.match(/<cas:authenticationFailure code="(.*)">(.*?)</)
        if (err) throw { code: err[1], msg: h.decodeEntities(err[2]), raw_response: body }
    }
    throw { msg: "Problème technique, veuillez ré-essayer plus tard." }
}


const save_allowed_ticket = (sessionStore: session.Store, ticket: string, info: ticket_info) => {
    if (!ticket) { console.trace(); throw "internal error" }
    //console.log('save_allowed_ticket', ticket, info)
    // @ts-expect-error
    sessionStore.set(ticket, info, (err) => {
        console.log("storing ticket", ticket, "done")
        if (err) console.error(err)
    })
}

function expire_session_uid(sessionStore: session.Store, sessionID: string) {
    sessionStore.get(sessionID, (err, session) => {
        if (err) {
            console.error(err)
        } else {
            sessionStore.set(sessionID, { ...session, validated_uid: new Date(0) } as SessionData)
        }
    })
}

async function expire_session_uid_from_ticket(sessionStore: session.Store, mongo_collection: SessionsCollection, ticket: string) {
    try {
        const entry = await mongo_collection.findOne({ "session.ticket_for_SLO": ticket })
        console.log("logoutRequest ticket_info", entry)
        const sessionID = entry?._id
        if (sessionID) {
            console.log("expiring uid of session", sessionID)
            // NB: keeping "validated_otp" in case user re-log with same user. If different user, "validated_otp" will be ignored
            expire_session_uid(sessionStore, sessionID)
        }
    } catch (err) {
        console.error(err)
    }
}

const sessionStore_get = (sessionStore: session.Store, id: string) => (
    new Promise((resolve, reject) => {
        sessionStore.get(id, (err, info) => {
            if (err) {
                console.error(err)
                return reject()
            } else {
                resolve(info)
            }
        })
    })
)

const get_allowed_ticket = async (sessionStore: session.Store, service: string, ticket: string) => {
    const info = await sessionStore_get(sessionStore, ticket) as ticket_info

    if (!info) {
    } else {
        //console.log("removing ticket", ticket, info)
        sessionStore.destroy(ticket) // only once
    }

    if (!info || !info.uid) {
        throw "unknown ticket " + ticket + " for service " + service + " (already validated? or passed directly from cas_server_validating_password to service?)"
    } else if (info.service !== service) {
        throw "invalid service: at login= " + info.service + "  at validate= " + service
    } else if (h.seconds_since(info.date) > conf.ticket_validity_seconds) {
        throw "ticket expired " + ticket + " : issued " + h.seconds_since(info.date) + " seconds ago"
    } else {
        console.log("ticket", ticket, "is valid for uid", info.uid)
        return info
    }
}

function set_validated_otp(req: LoginRequest, method: string) {
    h.my_log(req, 'valid OTP', { method })
    req.session.validated_otp = new Date()
    // will set session storage validity
    req.session.cookie.maxAge = conf.otp_validity_seconds * 1000
}

async function get_logged_user_in_session(req: LoginRequest, session: my_session, service: string, ticket: string, addServiceHashtoPath: boolean | 'with_query_params') {
    const v2_response = await casv2_validate_ticket(service, ticket, addServiceHashtoPath);
    console.log("used ticket", ticket, "to know the logged user ", v2_response.uid, ". Saving ticket and response ");

    if (session.uid && session.uid !== v2_response.uid) {
        if (session.validated_otp) {
            console.log("dropping OTP for previous user", session.uid)
        }
        console.log(req.ip, "logged user changed", session.uid, "=>", v2_response.uid)
        delete session.validated_otp
        delete session.validated_FranceConnect_AND_password
        delete session.long_term_otp
    }
    session.uid = v2_response.uid;
    session.validated_uid = new Date()
    session.ticket_for_SLO = ticket
    if (v2_response.raw_response.includes('<cas:first_clientName>FranceConnect</cas:first_clientName>')) {
        session.validated_FranceConnect_AND_password = true
    }
    const get_attr_values = (attr: string) => (
        [...v2_response.raw_response.matchAll(new RegExp(`<cas:${attr}>(.*)<\/cas:${attr}>`, 'g'))].map(m => m[1])
    )
    // allow conf.no_otp / conf.no_otp.if_not_activated_for_user_and to decide based on user attrs
    session.attrs = Object.fromEntries(
        (conf.cas_server_validating_password_attrs_to_keep_in_session ?? [])
            .map(attr => [attr, get_attr_values(attr)])
    )
    
    const amrs = get_attr_values('amr')
    let details = {} as { validated_otp_via_FC: boolean }
    if (amrs?.includes('mfa')) {
        set_validated_otp(req, 'franceconnect_mfa')
        details.validated_otp_via_FC = true
    }

    if (is_service_matching(conf.proxy_cas_services, service)) {
        // we can not reuse the response since it was done *without* the app pgtUrl
    } else {
        if (!session.ticket_to_v2_response)
            session.ticket_to_v2_response = {};
        session.ticket_to_v2_response[ticket] = v2_response
    }
    return details
}

async function login_page(res: Response, uid: string, ticket: string, error: string, params: { validated_otp_too_old?: false | { validity_seconds: number } }) {
    res.render('login.ejs', {
        error,
        ticket,
        params: {
            apiUrl: conf.api_url_public,
            uid,
            userHash: h.get_hash(conf.api_users_secret, uid),
            ...params,
        },
    })
}

function rememberMe_page(res: Response, ticket: string) {
    res.render('rememberMe.ejs', { ticket })
}

function require_a_ticket(res: Response, service: string, gateway?: boolean) {
    const redirectURL = conf.cas_server_validating_password_base_url_public + '/login?service=' + encodeURIComponent(ourUrl({ service }, true) + '&auth_checked') + (gateway ? '&gateway=true' : '');
    res.redirect(redirectURL);
}

const shouldAddServiceHashtoPath = (req: LoginRequest) => {
    const m = req.path.match(/login-(\w+)/)
    if (m) {
        return h.md5(req.query.service) === m[1] ? 'with_query_params' : true
    } else {
        return false
    }
}


function onLoginSuccess(req: LoginRequest, res: Response, ticket: string, consumed_ticket: boolean) {
    const service = req.query.service

    // NB: we remove the whole "ticket_to_v2_response" from session.
    // If parallel logins
    // - the first will consume v2_response
    // - the next one will have to use a new ticket
    const v2_response: v2_response = ticket && h.getAndDelete(req.session, 'ticket_to_v2_response')?.[ticket]
    if (ticket && consumed_ticket && !v2_response) {
        if (!is_service_matching(conf.proxy_cas_services, service)) {
            console.log("there were parallel logins. ticket", ticket, consumed_ticket, "is forgotten, will require a new one")
        }
        ticket = undefined
    }

    if (!ticket) {
        return require_a_ticket(res, service, Boolean(req.query.gateway));
    }
    let ticket_info: ticket_info = { 
        uid: req.session.uid, service,
        // if we already validated this ticket, use it
        v2_response,
        date: Date.now(),
        validated_otp: Boolean(req.session.validated_otp),
        sessionID: req.sessionID,
        addServiceHashtoPath: shouldAddServiceHashtoPath(req),
    }
    for (const hook of hooks.before_save_allowed_ticket) {
        hook(req, ticket_info)
    }
    save_allowed_ticket(req.sessionStore, ticket, ticket_info);

    if (service) {
        res.redirect(service + (service.includes("?") ? "&" : "?") + "ticket=" + encodeURIComponent(ticket));
    } else {
        res.send("Utilisateur correctement authentifié");
    }
}

async function validate_ticket(req: CasValidateRequest, cas_validate_ticket: typeof casv1_validate_ticket | typeof casv2_validate_ticket) {
    const ticket = req.query.ticket;
    const service = cleanup_service_url(req.query.service); // we must simplify service URL before comparison & before sending to cas_server_validating_password (because it will be encoded => not ignored)
    if (req.query.pgtUrl && !is_service_matching(conf.proxy_cas_services, service)) {
        throw "service " + service + " is not allowed to ask proxy tickets. Allow it in conf.proxy_cas_services"
    }
    const ticket_info = await get_allowed_ticket(req.sessionStore, service, ticket);
    if (!ticket_info.v2_response) {
        console.log("proxying ticket", cas_validate_ticket.name, ticket);

        const v2_response = await cas_validate_ticket(service, ticket, ticket_info.addServiceHashtoPath, req.query.pgtUrl);
        if (v2_response.uid !== ticket_info.uid) {
            console.log("logged user has changed. Expected:", ticket_info.uid, "got", v2_response.uid)
            expire_session_uid(req.sessionStore, ticket_info.sessionID)
            throw "logged user has changed";
        }

        if (cas_validate_ticket.name.match(/v2/)) {
            ticket_info.v2_response = v2_response;
        }
    }

    for (const hook of hooks.after_validate_ticket) {
        await hook(req, ticket_info, ticket, service)
    }  

    return ticket_info;
}

// to remove with Express v5, see https://stackoverflow.com/a/38083802/3005203
const handle_error = <T extends Request>(callback: (req: T, res: Response) => Promise<unknown>) => async (req: Request, res: Response, _next: NextFunction) => {
    try {
        await callback(req as T, res)
    } catch (err) {
        console.error(err)
        res.send("err")
    }
}

const throw_ = (e: any) => { throw e }

const is_req_allowed_ = (req: MyRequest, conds: req_allowed_conds, cond_name: string) => (
    conds.if_IP_in ? (
        conds.if_IP_in && range(req.ip, conds.if_IP_in)
    ) : throw_(`badly configured "${cond_name}"`)
)
const is_req_allowed = (req: MyRequest, cond_name: 'allow_api_req' | 'allow_back_channel_single_logout') => (
    is_req_allowed_(req, conf[cond_name], cond_name)
)

function check_api_req_allowed(req: MyRequest) {
    if (!is_req_allowed(req, 'allow_api_req')) throw "API not allowed " + req.ip
}

function is_validated_otp_too_old(validated_otp: Date | undefined, service: string) {
    if (validated_otp) {
        const validity_seconds = Math.min(...conf.max_otp_validity_per_service.filter(e => h.is_service_matching(e, service)).map(e => e.validity_seconds))
        if (validity_seconds !== Infinity) {
            //console.log("is_validated_otp_too_old", service, "validated: ", new Date(validated_otp), "validity_seconds", validity_seconds)
            return Date.now() - +validated_otp > validity_seconds * 1000 && { validity_seconds }
        }
    }
    return false
}


function get_valid_uid(session: my_session) {
    if (session.uid && h.seconds_since(+session.validated_uid) > conf.uid_validity_seconds) {
        console.log("must check uid has not changed", session.uid, ": issued", session.validated_uid)
        return undefined
    }
    return session.uid
}

let last_attempts: Record<string, number[]> = {}
const throttle_time_window = 2 /*minutes*/ * 60
function may_throttle(uid: string) {
    let now = Date.now()
    let attempts = last_attempts[uid] ?? []
    // only keep recent attempts
    attempts = attempts.filter(d => now - d < throttle_time_window * 1000)
    // throttle X seconds for X recent attemps 
    const throttle = attempts.length > 2 ? attempts.length /* seconds */ : 0
    if (throttle) console.log('throttling', uid, throttle, "seconds")    
    last_attempts[uid] = [...attempts, now]
    return h.setTimeoutPromise(throttle * 1000)
}

export function routing() {
    let router = express.Router();

    router.use(function (req: LoginRequest | CasValidateRequest, res: Response, next: NextFunction) {
        if (req.query.service) {
            // weird comparison from Jasig/Apereo CAS (*) will not work after we encode app service.
            // => simplify what we can to avoid some issues (eg: shib-auth-cas uses a different "entityId" encoding at login and serviceValidate, when using option "shibcas.entityIdLocation=embed")
            // (*) it thinks http://host/?foo=bar&boo is same as http://host/?foo=bar%26boo , cf https://issues.jasig.org/browse/CAS-1438 https://github.com/apereo/cas/pull/419 https://github.com/apereo/cas/commit/3975dad468a48340d739d3056175973c188c76cb
            req.query.service = simplify_service_url(req.query.service)
        }
        // it seems Chrome may cache redirect if not told otherwise
        res.header('Cache-Control', 'private, no-cache, no-store');
        
        next()
    } as any)

    router.get('/login*', handle_error(async function(req: LoginRequest, res: Response) {
        if (!req.session.cookie.originalMaxAge) {
            // increase validity, the default ttl is the one for saved tickets
            req.session.cookie.maxAge = conf.otp_validity_seconds * 1000
        }
    
        const ticket = req.query.ticket
        const service = req.query.service
        let consumed_ticket = false
        let details : { validated_otp_via_FC: boolean } | undefined
        if (service && !is_service_allowed(service)) {
            h.my_log(req, "service is not allowed (cf conf.allowed_services)")
            return res.send("Application non autorisée à utiliser CAS")
        }
        if (!get_valid_uid(req.session)) {
            if (req.query.gateway) {
                return res.redirect(service) // no way
            } else if (!ticket) {
                return require_a_ticket(res, service);
            } else {
                try {
                    consumed_ticket = true
                    details = await get_logged_user_in_session(req, req.session, service, ticket, shouldAddServiceHashtoPath(req));
                } catch (err) {
                    console.error(err)
                    return res.send("erreur: " + err + html_remove_ticket_script)
                }
            }
        }

        try {
            if (req.query.ask == 'rememberMe') {
                rememberMe_page(res, ticket)
                return
            }
            const validated_otp_too_old = is_validated_otp_too_old(req.session.validated_otp, service)
            let no_need_otp = Boolean(req.session.validated_otp && !validated_otp_too_old) || await cond_no_otp.no_otp(req)
            if (no_need_otp === 'suggestActivatingOtp' && req.session.suggestActivatingOtp !== 'ignore') {
                req.session.suggestActivatingOtp = 'ignore'
                res.render('suggestActivatingOtp.ejs', { service })
            } else if (no_need_otp) {
                if (!ticket && 'auth_checked' in req.query) {
                    return res.redirect(service) // back from password CAS with no ticket => it must be CAS gateway
                }
                if (req.session.validated_otp && !details?.validated_otp_via_FC) {
                    h.my_log_if_ticket(req, "reusing validated OTP from session")
                }
                onLoginSuccess(req, res, ticket, consumed_ticket)
            } else if (req.query.gateway) {
                return res.redirect(service) // no way
            } else {
                h.my_log(req, "requiring OTP", validated_otp_too_old ? { validated_otp_too_old: true } : {})
                login_page(res, req.session.uid, ticket, h.getAndDelete(req.session, 'error'), { validated_otp_too_old });
            }
        } catch (err) {
            console.error(err)
            return res.send("erreur: " + err)
        }
    }))

    router.post('/login*', handle_error(async function(req: any, res) {
        if (req.body.logoutRequest) {
            if (is_req_allowed(req, 'allow_back_channel_single_logout')) {
                if (is_service_allowed(req.query.service)) { // sanity check

                    const ticket = (req.body.logoutRequest.match(/SessionIndex>(.*?)</) || [])[1]
                    console.log("logoutRequest", ticket)
                    expire_session_uid_from_ticket(req.sessionStore, req.mongo_collection, ticket) // (done async)
                    
                    // proxy SLO to application
                    fetch(req.query.service, { method: 'POST', redirect: 'manual', body: new URLSearchParams(req.body) })
                        .catch(err => {
                            console.warn(`Unable to propagate SingleLogout to ${req.query.service} because of ${err}`);
                        });
                }
            } else {
                console.error("ignoring SingleLogout request from IP", req.ip, " since it is not allowed in conf.allow_back_channel_single_logout.if_IP_in")
            }
            res.send('')
        } else if (req.body.rememberMe && req.session.validated_otp) {
            req.session.long_term_otp = req.body.rememberMe !== 'skip'
            if (req.session.long_term_otp) {
                h.my_log(req, 'setting long_term_otp')
                // set cookie & session validity
                req.session.cookie.maxAge = conf.otp_long_term_validity_seconds * 1000
            }
            onLoginSuccess(req, res, req.body.ticket, true);
        } else if (req.body.token && req.session.uid) {
            const uid = req.session.uid
            may_throttle(uid).then(() => (
                verifyOtp(uid, req.body.token)
            )).then(method => {
                delete last_attempts[uid]
                set_validated_otp(req, method)
                res.redirect(ourUrl({ ...h.pick(req.query, 'service', 'renew'), ask: 'rememberMe', ticket: req.body.ticket }))
            }).catch(err => {
                login_page(res, uid, req.body.ticket, err, {})
            })
        } else {
            const cookie_for_context = req.header('cookie')?.match(/(connect.sid=[^; ]*)/)?.[1]
            const { uid_hint } = req.body
            if (!cookie_for_context) {
                h.my_log(req, "missing session cookie", { uid_hint })
                res.send(`<p>Votre navigateur n'accepte pas correctement les cookies. Veuillez essayer un autre navigateur ?</p>
                            <p><button onclick="location.href = location.href">Réessayer</button></p>`)
                return
            }
            h.my_log(req, "expired session?", { cookie_for_context, uid_hint })
            req.session.error = "La session avait expiré, veuillez recommencer"
            res.redirect(ourUrl(h.pick(req.query, 'service', 'renew')))
        }
    }))
    
    router.get('/validate', handle_error(async function (req: CasValidateRequest, res) {
        try {
            const ticket_info = await validate_ticket(req, casv1_validate_ticket);
            res.send("yes\n" + ticket_info.uid + "\n")
        } catch (err) {
	    if (err) console.error(err)
            res.send("no\n\n")
        }
    }))

    const serviceValidate = async function (req: CasValidateRequest, res: Response) {
        res.header('Content-Type', 'application/xml; charset=UTF-8')
        try {
            const ticket_info = await validate_ticket(req, casv2_validate_ticket);
            res.send(ticket_info.v2_response.raw_response)
        } catch (err) {
            if (err) console.error(err)
            res.send(validateErrorXml)
        }
    }
    router.get('/serviceValidate', handle_error(serviceValidate))
    router.get('/p3/serviceValidate', handle_error(serviceValidate))

    router.get('/proxyValidate', handle_error(async function (req: CasValidateRequest, res) {
        if (req.query.ticket?.match(/^PT-/)) {
            // proxy unchanged request to cas_server_validating_password
            res.header('Content-Type', 'application/xml; charset=UTF-8')
            res.send(await (await fetchFromCas('/proxyValidate', req.query)).text())
        } else {
            await serviceValidate(req, res)
        }
    }))

    router.get('/proxy', handle_error(async function (req: CasValidateRequest, res) {
        // proxy unchanged request to cas_server_validating_password
        res.header('Content-Type', 'application/xml; charset=UTF-8')
        res.send(await (await fetchFromCas('/proxy', req.query)).text())
    }))

    router.get('/logout', handle_error(async function (req: MyRequest<{ remove_session?: string }>, res) {
        if ("remove_session" in req.query) {
            h.my_log(req, "logout")
            req?.session?.destroy(_ => {})
        }
        if ("noservice" in req.query) {
            res.send("")
        } else {
            res.redirect(conf.cas_server_validating_password_base_url_public + '/logout?' + querystring.stringify(req.query))
        }
    }))

    router.get('/session', handle_error(async function (req: MyRequest, res) {
        res.render('session.ejs', { session: h.pick(req.session, "validated_otp") })
    }))

    // logout all user sessions
    router.delete('/api/ssoSessions', handle_error(async function (req: MyRequest<{ username: string }>, res) {
        check_api_req_allowed(req)
        if (!req.query.username) throw "missing query param 'username' to logout"
        res.send(await req.mongo_collection.deleteMany({ "session.uid": req.query.username }))
    }))

    router.get('/log', (_req, res) => res.send(''))

    return router
}
