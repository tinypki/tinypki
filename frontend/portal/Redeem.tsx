import {DownloadOutlined, LoginOutlined} from "@ant-design/icons";
import {Alert, Button, Card, Descriptions, Divider, Flex, Form, Input, Skeleton, Steps, Typography} from "antd";
import {type ReactNode, useEffect, useState} from "react";
import {useSearchParams} from "react-router";

import type {Enrollment, EnrollmentStep, Offer, RedeemInit} from "../src/api/types";
import {Tags} from "../src/components/Tags";
import {
    downloadBundle, endEnrollment, getEnrollment, getRedeemOptions, initRedeem, type IssuedBundle, normalizeRedeemCode,
    redeem, type RedeemOptions, sendCode, signInUrl, startRedeem, verifyCode,
} from "../src/lib/redeem";
import {InstallGuide} from "./InstallGuide";
import {useTexts} from "./language";
import {translateMessage} from "./messages";
import {PageFrame} from "./PageFrame";

type Stage =
    | { name: "loading" | "code" }
    | { name: "confirm"; enrollment: Enrollment }
    | { name: "request"; init: RedeemInit }
    | { name: "password" | "verify" | "download"; bundle: IssuedBundle };

const STEP: Record<Stage["name"], number> = {loading: 0, code: 0, confirm: 0, request: 1, password: 2, verify: 2, download: 3};

/** For collaborators who get a certificate without an invitation. */
function SelfServiceButtons({providers, only}: { providers: string[]; only: boolean }) {
    const {t} = useTexts();

    return providers.length > 0 && (
        <Flex vertical gap={12}>
            {!only && <Divider plain style={{margin: 0}}>{t.orWithoutCode}</Divider>}
            {providers.map((name) => (
                <Button key={name} size="large" icon={<LoginOutlined/>} href={signInUrl(name)} block>{t.signInWith(name)}</Button>
            ))}
        </Flex>
    );
}

/** A one-time code sent by e-mail or SMS. */
function CodeConfirmation({step, onDone}: { step: EnrollmentStep; onDone: () => Promise<void> }) {
    const [sent, setSent] = useState(false);
    const [error, setError] = useState<Error | null>(null);
    const [busy, setBusy] = useState(false);
    const [form] = Form.useForm<{ code: string }>();
    const {t, translate} = useTexts();

    const run = async (action: () => Promise<unknown>) => {
        setBusy(true);
        setError(null);

        try {
            await action();
        } catch (e) {
            setError(e as Error);
        } finally {
            setBusy(false);
        }
    };

    const send = () => run(async () => {
        await sendCode(step.id);
        form.resetFields();
        setSent(true);
    });

    return (
        <Form form={form} layout="vertical" requiredMark={false}
              onFinish={({code}) => run(async () => {
                  await verifyCode(step.id, code);
                  await onDone();
              })}>
            <Flex vertical gap={16}>
                <Typography.Text>
                    {(sent ? t.enterCodeSentTo : step.type === "EMAIL" ? t.confirmEmail : t.confirmPhone)(step.hint ?? "")}
                </Typography.Text>
                {sent && (
                    <Form.Item name="code" style={{margin: 0}} normalize={(value: string) => value.replace(/\D/g, "").slice(0, 6)}
                               rules={[{required: true, len: 6, message: t.codeLength}]} validateTrigger="onSubmit">
                        <Input className="mono" size="large" inputMode="numeric" autoComplete="one-time-code" autoFocus
                               aria-label={t.code} placeholder="123456"/>
                    </Form.Item>
                )}
                {error && <Alert type="error" showIcon title={translate(error.message)}/>}
                {sent
                    ? <Flex vertical gap={8}>
                        <Button type="primary" size="large" htmlType="submit" loading={busy} block>{t.confirm}</Button>
                        <Button type="link" disabled={busy} onClick={() => void send()} block>{t.sendAnotherCode}</Button>
                    </Flex>
                    : <Button type="primary" size="large" loading={busy} onClick={() => void send()} block>
                        {step.type === "EMAIL" ? t.sendEmail : t.sendSms}
                    </Button>}
            </Flex>
        </Form>
    );
}

function OfferCard({offer, onChoose}: { offer: Offer; onChoose: (offer: Offer) => Promise<void> }) {
    const [error, setError] = useState<Error | null>(null);
    const [busy, setBusy] = useState(false);
    const {t, duration, translate} = useTexts();
    const problem = error?.message ?? offer.problem;

    const choose = async () => {
        setBusy(true);
        setError(null);

        try {
            await onChoose(offer);
        } catch (e) {
            setError(e as Error);
            setBusy(false);
        }
    };

    return (
        <Card size="small" title={offer.blueprint}>
            <Flex vertical gap={12}>
                {(offer.common_name || offer.subject_alt_names.length > 0) && (
                    <Descriptions column={1} size="small" items={[
                        ...(offer.common_name ? [{key: "cn", label: t.name, children: offer.common_name}] : []),
                        ...(offer.subject_alt_names.length
                            ? [{key: "sans", label: t.alternativeNames, children: <Tags values={offer.subject_alt_names}/>}] : []),
                        {key: "validity", label: t.validity, children: t.upTo(duration(offer.not_after))},
                    ]}/>
                )}
                {problem && <Alert type="warning" showIcon title={translate(problem)}/>}
                {!offer.problem && (
                    <Button type="primary" loading={busy} onClick={() => void choose()} block>{t.getThisCertificate}</Button>
                )}
            </Flex>
        </Card>
    );
}

/** Signing in with an identity provider and confirming addresses, for an invitation or instead of one. */
function ConfirmStep({enrollment, reload, onDone, onRestart}: {
    enrollment: Enrollment;
    reload: () => Promise<void>;
    onDone: (init: RedeemInit) => void;
    onRestart: () => void;
}) {
    const [confirming, setConfirming] = useState<string | null>(null);
    const {account, provider, error, offers} = enrollment;
    const {t, translate} = useTexts();
    const isInvitation = enrollment.kind === "INVITATION";
    // the steps of a self-service certificate begin once it has been chosen
    const chosen = offers.find((o) => o.blueprint === confirming);
    const step = (isInvitation ? enrollment.steps : chosen?.steps ?? [])[0];
    const [failure, setFailure] = useState<Error | null>(null);
    const ready = isInvitation ? !step : !!chosen && !step && !chosen.problem;

    useEffect(() => {
        let current = true;

        if (ready) {
            startRedeem(isInvitation ? undefined : confirming!).then(
                (init) => current && onDone(init), (e: Error) => current && setFailure(e));
        }

        return () => {
            current = false;
        };
        // onDone only changes the page's state
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [ready, isInvitation, confirming]);

    const signIn = (label: string, chooseAccount: boolean) => (
        <Button type="primary" size="large" icon={<LoginOutlined/>} block
                href={signInUrl(isInvitation ? null : provider, chooseAccount)}>{label}</Button>
    );

    let content: ReactNode;

    if (failure) {
        content = <Alert type="error" showIcon title={translate(failure.message)}/>;
    } else if (error) {
        content = signIn(t.signInAgain(provider ?? ""), true);
    } else if (step?.type === "SIGN_IN") {
        content = <>
            <Typography.Text>{t.signInRequired(step.provider ?? "")}</Typography.Text>
            {signIn(t.signInWith(step.provider ?? ""), false)}
        </>;
    } else if (step) {
        content = <CodeConfirmation key={step.id} step={step} onDone={reload}/>;
    } else if (ready) {
        content = <Skeleton active/>;
    } else if (!isInvitation && !account) {
        // came back without finishing
        content = signIn(t.signInWith(provider ?? ""), false);
    } else if (!offers.length) {
        content = <>
            <Alert type="warning" showIcon title={t.noOffer} description={t.noOfferHint(provider ?? "")}/>
            {signIn(t.useAnotherAccount, true)}
        </>;
    } else {
        content = offers.map((offer) => (
            <OfferCard key={offer.blueprint} offer={offer} onChoose={async ({blueprint}) => setConfirming(blueprint)}/>
        ));
    }

    return (
        <Flex vertical gap={20}>
            {error && <Alert type="error" showIcon title={translate(error)}/>}
            {account && (
                <Typography.Text type="secondary">
                    {t.signedInWith(provider ?? "", account.username ?? account.email ?? account.name ?? "")}
                </Typography.Text>
            )}
            {content}
            <Button type="link" onClick={onRestart} block>{t.startOver}</Button>
        </Flex>
    );
}

function CodeStep({notice, onDone}: { notice: string | null; onDone: (init: RedeemInit) => Promise<void> }) {
    const [error, setError] = useState<Error | null>(null);
    const [busy, setBusy] = useState(false);
    const [options, setOptions] = useState<RedeemOptions | null>(null);
    const {t, translate} = useTexts();

    useEffect(() => {
        // the form for the code works without them
        getRedeemOptions().then(setOptions, () => setOptions({providers: [], invitations: true}));
    }, []);

    if (!options) {
        return <Skeleton active/>;
    }

    const submit = async ({code}: { code: string }) => {
        setBusy(true);
        setError(null);

        try {
            await onDone(await initRedeem(code));
        } catch (e) {
            setError(e as Error);
            setBusy(false);
        }
    };

    return <>
        {notice && <Alert type="warning" showIcon title={notice}/>}
        {!options.invitations && (
            <Alert type="info" showIcon title={t.invitationsOff}
                   description={options.providers.length ? t.invitationsOffSignIn : t.invitationsOffContact}/>
        )}
        {options.invitations && <Form layout="vertical" onFinish={submit} requiredMark={false}>
            <Form.Item name="code" label={t.invitationCode} normalize={normalizeRedeemCode} rules={[
                {required: true, message: t.invitationCodeMissing},
                {len: 24, message: t.invitationCodeLength},
            ]} validateTrigger="onSubmit">
                <Input className="mono" size="large" placeholder="XXXX-XXXX-XXXX-XXXX-XXXX" autoComplete="off"
                       spellCheck={false} autoFocus/>
            </Form.Item>
            <Flex vertical gap={16}>
                {error && <Alert type="error" showIcon title={translate(error.message)}/>}
                <Button type="primary" size="large" htmlType="submit" loading={busy} block>{t.continue}</Button>
            </Flex>
        </Form>}
        <SelfServiceButtons providers={options.providers} only={!options.invitations}/>
    </>;
}

function RequestStep({init, onDone}: { init: RedeemInit; onDone: (bundle: IssuedBundle) => void }) {
    const [error, setError] = useState<Error | null>(null);
    const [busy, setBusy] = useState(false);
    const {cn, sans, not_after, keygen_flow} = init.requirements;
    const {t, duration} = useTexts();
    // what the user can do about it, if it's one of the errors that are explained
    const explanation = error && translateMessage(error.message, t.messages);

    const submit = async () => {
        setBusy(true);

        try {
            onDone(await redeem(init));
        } catch (e) {
            console.error("Unable to obtain the certificate", e);
            setError(e as Error);
            setBusy(false);
        }
    };

    return (
        <Flex vertical gap={20}>
            <Descriptions column={1} bordered size="small" items={[
                ...(cn ? [{key: "cn", label: t.name, children: cn}] : []),
                {key: "sans", label: t.alternativeNames, children: <Tags values={sans}/>},
                {key: "validity", label: t.validity, children: t.upTo(duration(not_after))},
            ]}/>
            <Typography.Text>
                {keygen_flow === "CLIENT_SIDE"
                    ? t.keyFromBrowser
                    : t.keyFromServer}
            </Typography.Text>
            {error
                ? <Alert type="error" showIcon title={t.requestFailed} description={<>
                    {explanation && <Typography.Paragraph strong>{explanation}</Typography.Paragraph>}
                    <Typography.Paragraph>{t.requestFailedHint}</Typography.Paragraph>
                    <pre className="mono pem" style={{whiteSpace: "pre-wrap"}}>{String(error.stack ?? error)}</pre>
                </>}/>
                : <Button type="primary" size="large" loading={busy} onClick={submit} block>{t.requestCertificate}</Button>}
        </Flex>
    );
}

function PasswordStep({password, onDone}: { password: string; onDone: () => void }) {
    const {t} = useTexts();

    return <Flex vertical gap={20}>
        <Typography.Text>{t.passwordHint}</Typography.Text>
        <Typography.Text className="mono" copyable strong style={{fontSize: 26, textAlign: "center"}}>
            {password}
        </Typography.Text>
        <Button type="primary" size="large" onClick={onDone} block>{t.passwordCopied}</Button>
    </Flex>;
}

function VerifyStep({password, onDone, onBack}: { password: string; onDone: () => void; onBack: () => void }) {
    const {t} = useTexts();

    return <Form layout="vertical" onFinish={onDone} requiredMark={false}>
        <Form.Item name="password" label={t.passwordCheck} validateTrigger="onSubmit" rules={[{
            validator: async (_, value?: string) => {
                if (value?.trim() !== password) {
                    throw new Error(t.passwordWrong);
                }
            },
        }]}>
            <Input.Password size="large" autoComplete="off" autoFocus/>
        </Form.Item>
        <Flex vertical gap={8}>
            <Button type="primary" size="large" htmlType="submit" block>{t.checkPassword}</Button>
            <Button type="link" onClick={onBack} block>{t.showPasswordAgain}</Button>
        </Flex>
    </Form>;
}

function DownloadStep({bundle}: { bundle: IssuedBundle }) {
    const [downloaded, setDownloaded] = useState(false);
    const {t} = useTexts();

    return (
        <Flex vertical gap={20}>
            <Typography.Text>{t.downloadHint}</Typography.Text>
            <Button type={downloaded ? "default" : "primary"} size="large" icon={<DownloadOutlined/>} block
                    onClick={() => {
                        downloadBundle(bundle);
                        setDownloaded(true);
                    }}>
                {downloaded ? t.downloadAgain : t.download}
            </Button>
            {downloaded && <InstallGuide/>}
        </Flex>
    );
}

// what the address says after a sign-in that led nowhere
const SIGN_IN_NOTICES: Partial<Record<string, "signInExpired" | "signInFailed">> = {
    expired: "signInExpired",
    failed: "signInFailed",
};

export default function Redeem() {
    const [stage, setStage] = useState<Stage>({name: "loading"});
    const [params, setParams] = useSearchParams();
    const [notice] = useState(() => SIGN_IN_NOTICES[params.get("sign-in") ?? ""] ?? null);
    const {t} = useTexts();
    let content: ReactNode;

    const reload = async () => {
        const enrollment = await getEnrollment();
        setStage(enrollment.active ? {name: "confirm", enrollment} : {name: "code"});
    };

    useEffect(() => {
        if (params.has("sign-in")) {
            setParams({}, {replace: true});
        }

        // continues after the redirect from an identity provider
        reload().catch(() => setStage({name: "code"}));
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    const restart = async () => {
        // the cookie expires by itself if this fails
        await endEnrollment().catch(() => undefined);
        setStage({name: "code"});
    };

    switch (stage.name) {
        case "loading":
            content = <Skeleton active/>;
            break;
        case "code":
            content = <CodeStep notice={notice && t[notice]} onDone={async (init) => {
                if (init.steps.length) {
                    await reload();
                } else {
                    setStage({name: "request", init});
                }
            }}/>;
            break;
        case "confirm":
            content = <ConfirmStep enrollment={stage.enrollment} reload={reload} onRestart={() => void restart()}
                                   onDone={(init) => setStage({name: "request", init})}/>;
            break;
        case "request":
            content = <RequestStep init={stage.init} onDone={(bundle) => setStage({name: "password", bundle})}/>;
            break;
        case "password":
            content = <PasswordStep password={stage.bundle.password}
                                    onDone={() => setStage({name: "verify", bundle: stage.bundle})}/>;
            break;
        case "verify":
            content = <VerifyStep password={stage.bundle.password}
                                  onDone={() => setStage({name: "download", bundle: stage.bundle})}
                                  onBack={() => setStage({name: "password", bundle: stage.bundle})}/>;
            break;
        case "download":
            content = <DownloadStep bundle={stage.bundle}/>;
    }

    return (
        <PageFrame title={t.getYourCertificate} width={560}>
            <Card>
                <Flex vertical gap={24}>
                    <Typography.Title level={3} style={{margin: 0}}>{t.getYourCertificate}</Typography.Title>
                    <Steps className="redeem-steps" size="small" current={STEP[stage.name]} titlePlacement="vertical" responsive={false}
                           items={t.steps.map((title) => ({title}))}/>
                    {content}
                </Flex>
            </Card>
        </PageFrame>
    );
}
