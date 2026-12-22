# The nightly database backup (services/backend/src/backup). index.mjs is bundled by lib/stack.ts.
FROM public.ecr.aws/lambda/nodejs:24
# pg_dump refuses to dump a server newer than itself: raise this with Supabase's major version.
RUN dnf install -y postgresql17 && dnf clean all
COPY index.mjs ${LAMBDA_TASK_ROOT}/
CMD ["index.handler"]
