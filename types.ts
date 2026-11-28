import type { Request } from "express"
import type { SessionOptions } from "express-session"
import type { Collection } from "mongodb"

export type service_tests = { regexp?: string | RegExp, domains_and_hostnames?: string[] }

export type req_cond = (req: MyRequest<{ service?: string }>) => Promise<boolean|'suggestActivatingOtp'>
export type req_allowed_conds = { if_IP_in?: string[] }

export type conds = { 
  if_IP_in?: string | string[]
  if?: req_cond
  if_any?: (req_cond)[]
  if_service?: service_tests
  if_not_service?: service_tests
}

export type Conf = {
  port?: number
  our_base_url: string
  cas_server_validating_password_base_url_public: string
  cas_server_validating_password_base_url_internal: string
  cas_server_validating_password_attrs_to_keep_in_session?: string[]
  allowed_services: service_tests
  proxy_cas_services: service_tests
  no_otp: conds & { if_not_activated_for_user_and?: conds }
  max_otp_validity_per_service: ({ validity_seconds: number /*seconds*/ } & service_tests)[]
  api_url_public: string
  api_url_internal: string
  api_password: string
  api_users_secret: string

  ticket_validity_seconds: number
  uid_validity_seconds: number
  otp_validity_seconds: number
  otp_long_term_validity_seconds: number

  trust_proxy?: string | string[]

  allow_back_channel_single_logout: req_allowed_conds
  allow_api_req: req_allowed_conds

  session_store: {
      mongoUrl: string
      options: SessionOptions
  }

  plugins: Record<string, any>
}

export type v2_response = { uid: string, raw_response: string }
export type ticket_info = { uid: string, service: string, v2_response?: v2_response, date: number, validated_otp: boolean, sessionID: string, addServiceHashtoPath: boolean | 'with_query_params' }

type FlattenUnion<T> = {
  [K in T extends unknown ? keyof T : never]?:
    T extends Record<K, infer V> ? V : never;
};

type session_but_not_validated = { uid: string, validated_uid: Date, ticket_for_SLO: string, ticket_to_v2_response: Record<string, v2_response> } /* (ticket consumed) */
type session_validated = { uid: string, validated_uid: Date, ticket_for_SLO: string, attrs: undefined | Record<string, string[]>, validated_FranceConnect_AND_password: undefined | true, validated_otp: Date, long_term_otp: boolean }
export type my_session = FlattenUnion<session_but_not_validated | session_validated> & { error?: any, suggestActivatingOtp?: 'ignore' }

export type SessionsCollection = Collection<{ _id: string }>

export type MyRequest<T = {}> = Request<{}, {}, {}, T> & { session: my_session } & { mongo_collection: SessionsCollection }
export type CasValidateRequest = MyRequest<{ ticket: string, service: string, pgtUrl?: string }> & { session: my_session } & { mongo_collection: Collection }
export type LoginRequest = MyRequest<{ service: string, gateway?: string, ticket?: string, ask?: 'rememberMe' }> & { session: my_session } & { mongo_collection: Collection }

