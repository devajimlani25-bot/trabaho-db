CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  pass_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  sal_min INTEGER NOT NULL,
  sal_max INTEGER NOT NULL,
  difficulty INTEGER NOT NULL CHECK (difficulty BETWEEN 1 AND 5),
  time_to_learn TEXT NOT NULL,
  how_to_start TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS favorites (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, job_id)
);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);

INSERT INTO jobs (name, category, sal_min, sal_max, difficulty, time_to_learn, how_to_start) VALUES
('Customer service agent (BPO)','Business',18000,38000,1,'1-2 months','Strong English and a clear speaking voice. Companies train you on the job.'),
('Virtual assistant','Business',15000,45000,1,'1-3 months','Learn Google Workspace, email and calendar handling, then build a profile on OnlineJobs.ph.'),
('Online English tutor','Education',12000,35000,1,'1-2 months','Most platforms need a degree; add a TESOL or TEFL certificate for better rates.'),
('Content writer','Creative',15000,45000,2,'3-6 months','Write sample articles, learn basic SEO, and pitch to agencies and blogs.'),
('Graphic designer','Creative',18000,55000,2,'4-8 months','Learn Canva, then Figma or Adobe tools; build a portfolio of 8 to 10 projects.'),
('Video editor','Creative',18000,60000,2,'4-8 months','Practice with DaVinci Resolve or Premiere Pro; edit short-form content for creators.'),
('Electrician / technician (TESDA)','Trades',15000,40000,2,'3-6 months','Take a TESDA NC II course and pass the assessment. Overseas pay is much higher.'),
('Welder (TESDA)','Trades',15000,45000,2,'3-6 months','Earn TESDA NC II. Skilled welders are in demand for shipbuilding and abroad.'),
('Digital marketer','Business',22000,75000,3,'6-9 months','Learn Meta Ads, Google Ads and analytics; run small campaigns to show results.'),
('Teacher','Education',27000,55000,3,'4 years + LET','BEED or BSED degree and the Licensure Exam for Teachers. Public pay follows the salary grade scale.'),
('UI/UX designer','Tech',28000,95000,3,'8-12 months','Learn Figma, user research and design systems; publish 3 case studies.'),
('Web developer','Tech',25000,95000,3,'6-12 months','HTML, CSS, JavaScript, then a framework like React. Build and deploy real projects.'),
('Data analyst','Tech',30000,85000,3,'6-12 months','Excel, SQL, then Power BI or Tableau. Analyze public datasets for your portfolio.'),
('Project manager','Business',50000,130000,3,'2-4 years','Start as a coordinator, then add PMP or Scrum certification.'),
('Accountant (CPA)','Business',25000,90000,4,'4 years + board exam','BS Accountancy, then the CPA board exam. Big Four auditors earn more after a few years.'),
('Nurse','Health',25000,50000,4,'4 years + board exam','BS Nursing and the PNLE. Pay abroad is several times higher than local rates.'),
('Civil engineer','Engineering',30000,90000,4,'5 years + board exam','BS Civil Engineering and the CE licensure exam. Specialize in structures or project management.'),
('Software engineer','Tech',35000,160000,4,'1-2 years','Strong programming fundamentals, data structures and a few substantial projects, or a CS degree.'),
('Cybersecurity analyst','Tech',45000,140000,4,'1-2 years','Networking basics, Linux, then Security+ or similar. Practice on TryHackMe.'),
('Cloud / DevOps engineer','Tech',55000,170000,5,'1.5-3 years','Linux, networking, AWS or Azure, Docker and CI/CD. Usually follows a developer or sysadmin role.');
