import * as crypto from 'crypto';
import type { Request } from 'express';
// @ts-ignore
import parse_user_agent from 'parse-user-agent';
import type { CasValidateRequest, LoginRequest, MyRequest, service_tests } from '../types.ts';


export const seconds_since = (date: number) => (Date.now() - date) / 1000

function raw_hash(algo: 'SHA256'|'MD5', data: string) {
    const hash = crypto.createHash(algo);
    hash.update(data)
    return hash.digest('hex')
}

export function md5(data: string) {
    return raw_hash('MD5', data)
}

export function get_hash(api_users_secret: string, uid: string) {
    const d = new Date();
    const present_salt = d.getUTCDate()+d.getUTCHours().toString();
    //console.log("present-salt for", uid, ":", present_salt);
    return raw_hash('SHA256', raw_hash('MD5', api_users_secret) + uid+present_salt);  
}

export function getAndDelete<T extends object, K extends keyof T>(o: T, key: K) {
    const val = o[key]
    delete o[key]
    // @ts-ignore
    return val
}

export function pick<T extends object, K extends keyof T>(o: T, ...keys: Array<K>) {
    // @ts-expect-error
    let r: Pick<T, K> = {}
    for (const key of keys) {
        // @ts-ignore
        if (o[key]) r[key] = o[key]
    }
    // @ts-ignore
    return r
}

 const matches_domains_and_hostnames = (domains_and_hostnames: string[], hostname: string) => (
    domains_and_hostnames.some(domain_or_hostname => (
        hostname === domain_or_hostname || hostname.endsWith("." + domain_or_hostname)
    ))
)



export const is_service_matching = (service_tests: service_tests, service: string) => Boolean(
    service_tests.regexp && service.match(service_tests.regexp) ||
    service_tests.domains_and_hostnames && matches_domains_and_hostnames(service_tests.domains_and_hostnames, new URL(service).hostname)
)

export function decodeEntities(encodedString: string) {
    const translate_re = /&(apos|quot|amp|lt|gt);/g;
    const translate: Record<any, string> = { apos: "'", quot: '"', amp : "&", lt  : "<", gt  : ">" };
    return encodedString
        .replace(translate_re, (_, entity) => (
            translate[entity]
        )).replace(/&#(\d+);/gi, (_, numStr) => (
            String.fromCharCode(parseInt(numStr, 10)) // needed for XML?
        ));
}

export async function esupUserApps_canAccess(conf_esupUserApps: { url: string }, uid: string, app: string) {
    console.log("checking canAccess", uid, app)
    const response = await fetch(conf_esupUserApps.url + '/canAccess?' + new URLSearchParams({ uid, app }).toString())
    if (response.ok) return true
    if (response.status === 403) return false
    console.error(response)
    throw "esupUserApps_canAccess failed"
}

export function my_log(req_for_context: MyRequest, msg: string, details?: Record<string, any>) {
    const req = req_for_context
    let ua = req?.get('User-Agent')
    if (ua) ua = parse_user_agent(ua)?.clean_ua
    // @ts-expect-error
    const service = req.query.service
    console.log(JSON.stringify({ msg, ip: req.ip, sessionID: req.sessionID, uid: req.session.uid, service, ...(details || {}), ua }))    
}

export function my_log_if_ticket(req: LoginRequest, msg: string, details?: Record<string, any>) {
    if (req.query.ticket) my_log(req, msg, details)
}

export const setTimeoutPromise = (time: number) => (
    new Promise((resolve, _) => setTimeout(resolve, time))
);
