-- Habilita a extensão "uuid-ossp" para geração de UUIDs
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Função para atualizar automaticamente a coluna 'updated_at'
CREATE OR REPLACE FUNCTION public.trigger_set_timestamp()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Tabela: leads
CREATE TABLE public.leads (
    id uuid PRIMARY KEY DEFAULT uuid_generate_v4(),
    nome text NOT NULL,
    email text NOT NULL UNIQUE,
    telefone text,
    interesse text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
ALTER TABLE public.leads ENABLE ROW LEVEL SECURITY;
CREATE TRIGGER set_leads_updated_at
BEFORE UPDATE ON public.leads
FOR EACH ROW
EXECUTE FUNCTION public.trigger_set_timestamp();

-- Tabela: usuarios
-- Esta tabela é vinculada a auth.users e armazena dados adicionais do usuário.
CREATE TABLE public.usuarios (
    id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    nome text NOT NULL,
    email text NOT NULL UNIQUE,
    role text DEFAULT 'aluno' NOT NULL CHECK (role IN ('aluno', 'professor', 'admin')),
    avatar_url text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
ALTER TABLE public.usuarios ENABLE ROW LEVEL SECURITY;
CREATE TRIGGER set_usuarios_updated_at
BEFORE UPDATE ON public.usuarios
FOR EACH ROW
EXECUTE FUNCTION public.trigger_set_timestamp();

-- Tabela: posts
CREATE TABLE public.posts (
    id uuid PRIMARY KEY DEFAULT uuid_generate_v4(),
    titulo text NOT NULL,
    conteudo text NOT NULL,
    autor_id uuid NOT NULL REFERENCES public.usuarios(id) ON DELETE CASCADE,
    publicado boolean DEFAULT FALSE NOT NULL,
    data_publicacao timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;
CREATE TRIGGER set_posts_updated_at
BEFORE UPDATE ON public.posts
FOR EACH ROW
EXECUTE FUNCTION public.trigger_set_timestamp();

-- Tabela: configuracoes
CREATE TABLE public.configuracoes (
    id uuid PRIMARY KEY DEFAULT uuid_generate_v4(),
    nome_empresa text NOT NULL,
    cor_primaria text NOT NULL,
    whatsapp text NOT NULL,
    logo_url text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
ALTER TABLE public.configuracoes ENABLE ROW LEVEL SECURITY;
CREATE TRIGGER set_configuracoes_updated_at
BEFORE UPDATE ON public.configuracoes
FOR EACH ROW
EXECUTE FUNCTION public.trigger_set_timestamp();

-- Tabela: arquivos
CREATE TABLE public.arquivos (
    id uuid PRIMARY KEY DEFAULT uuid_generate_v4(),
    nome text NOT NULL,
    url text NOT NULL,
    tipo text,
    tamanho bigint,
    uploaded_by uuid NOT NULL REFERENCES public.usuarios(id) ON DELETE CASCADE,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
ALTER TABLE public.arquivos ENABLE ROW LEVEL SECURITY;
CREATE TRIGGER set_arquivos_updated_at
BEFORE UPDATE ON public.arquivos
FOR EACH ROW
EXECUTE FUNCTION public.trigger_set_timestamp();

-- Função para lidar com novos usuários registrados em auth.users
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER AS $$
BEGIN
  INSERT INTO public.usuarios (id, email, nome, avatar_url)
  VALUES (NEW.id, NEW.email, COALESCE(NEW.raw_user_meta_data->>'full_name', NEW.email), NEW.raw_user_meta_data->>'avatar_url');
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER; -- SECURITY DEFINER para bypassar RLS para esta operação específica
ALTER FUNCTION public.handle_new_user() OWNER TO postgres; -- Garante que a função execute com privilégios de postgres

-- Trigger em auth.users para chamar handle_new_user após um novo registro
CREATE TRIGGER on_auth_user_created
AFTER INSERT ON auth.users
FOR EACH ROW
EXECUTE FUNCTION public.handle_new_user();


-- Políticas de Row Level Security (RLS)

-- Políticas para a tabela 'leads'
CREATE POLICY "Permitir que usuários anônimos insiram leads" ON public.leads
FOR INSERT WITH CHECK (auth.role() = 'anon');
CREATE POLICY "Permitir acesso total ao admin para leads" ON public.leads
FOR ALL USING (auth.uid() IN (SELECT id FROM public.usuarios WHERE role = 'admin'))
WITH CHECK (auth.uid() IN (SELECT id FROM public.usuarios WHERE role = 'admin'));

-- Políticas para a tabela 'usuarios'
CREATE POLICY "Permitir que usuários visualizem seu próprio perfil" ON public.usuarios
FOR SELECT USING (auth.uid() = id);
CREATE POLICY "Permitir acesso total ao admin para usuários" ON public.usuarios
FOR ALL USING (auth.uid() IN (SELECT id FROM public.usuarios WHERE role = 'admin'))
WITH CHECK (auth.uid() IN (SELECT id FROM public.usuarios WHERE role = 'admin'));

-- Políticas para a tabela 'posts'
CREATE POLICY "Permitir acesso de leitura público para posts publicados" ON public.posts
FOR SELECT USING (publicado = TRUE);
CREATE POLICY "Permitir acesso total ao admin para posts" ON public.posts
FOR ALL USING (auth.uid() IN (SELECT id FROM public.usuarios WHERE role = 'admin'))
WITH CHECK (auth.uid() IN (SELECT id FROM public.usuarios WHERE role = 'admin'));
CREATE POLICY "Permitir que professores gerenciem seus próprios posts" ON public.posts
FOR ALL USING (auth.uid() IN (SELECT id FROM public.usuarios WHERE role = 'professor') AND autor_id = auth.uid())
WITH CHECK (auth.uid() IN (SELECT id FROM public.usuarios WHERE role = 'professor') AND autor_id = auth.uid());

-- Políticas para a tabela 'configuracoes'
CREATE POLICY "Permitir acesso de leitura público para configurações" ON public.configuracoes
FOR SELECT USING (TRUE);
CREATE POLICY "Permitir acesso total ao admin para configurações" ON public.configuracoes
FOR ALL USING (auth.uid() IN (SELECT id FROM public.usuarios WHERE role = 'admin'))
WITH CHECK (auth.uid() IN (SELECT id FROM public.usuarios WHERE role = 'admin'));

-- Políticas para a tabela 'arquivos'
CREATE POLICY "Permitir que usuários visualizem seus próprios arquivos" ON public.arquivos
FOR SELECT USING (auth.uid() = uploaded_by);
CREATE POLICY "Permitir que usuários insiram seus próprios arquivos" ON public.arquivos
FOR INSERT WITH CHECK (auth.uid() IS NOT NULL AND uploaded_by = auth.uid());
CREATE POLICY "Permitir que usuários atualizem seus próprios arquivos" ON public.arquivos
FOR UPDATE USING (auth.uid() = uploaded_by) WITH CHECK (auth.uid() = uploaded_by);
CREATE POLICY "Permitir que usuários excluam seus próprios arquivos" ON public.arquivos
FOR DELETE USING (auth.uid() = uploaded_by);
CREATE POLICY "Permitir acesso total ao admin para arquivos" ON public.arquivos
FOR ALL USING (auth.uid() IN (SELECT id FROM public.usuarios WHERE role = 'admin'))
WITH CHECK (auth.uid() IN (SELECT id FROM public.usuarios WHERE role = 'admin'));


-- Inserção inicial de dados na tabela 'configuracoes'
INSERT INTO public.configuracoes (nome_empresa, cor_primaria, whatsapp)
VALUES ('Fazenda da Esperança Cursos de Formação', '#2563eb', '+5511999999999');